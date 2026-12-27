// Project:   hyperi-agent
// File:      crates/agent-linux/src/journald.rs
// Purpose:   Source that reads the systemd journal through journalctl
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Source that reads the systemd journal through `journalctl`.
//!
//! The journal is one stream. Its cursor is the journal's own cursor string for the last entry
//! handed to the pipeline, so a restart resumes after it. A stored cursor the journal no longer
//! holds sends a gap record and reads from the oldest entry.
//!
//! `journalctl -o json` runs as a child process on a blocking thread, which needs no libsystemd:
//! once for everything the journal holds, then with `-f` for what comes after, because `-f`
//! alone reads only the current boot on systemd 252 and later. Its stdout pipe is the only buffer: a stopped sink fills the channel, the thread
//! blocks in `blocking_send`, and `journalctl` blocks on the full pipe. One entry is held at a
//! time, and an entry over [`MAX_ENTRY_BYTES`] is dropped with a gap record.
//!
//! Some loss happens before the agent reads anything, and the journal says so itself: journald's
//! "Suppressed N messages" for a unit over its rate limit, its "Missed N kernel messages", and
//! the kernel's running `audit_lost` count. Each is sent as it is, with a gap record ahead of it
//! saying what was lost.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io::{self, BufReader, Read as _};
use std::process::{ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use agent_core::child::{Ended, Running};
use agent_core::config::{JournaldSection, StartSection};
use agent_core::cursor::{Cursor, StoredCursors, StreamId};
use agent_core::lines::{Line, read_capped_line};
use agent_core::platform::BuildError;
use agent_core::record::{AgentInfo, Host, Interned, Record};
use agent_core::source::{Emitter, Envelope, Halt, Source, SourceCtx, SourceError};
use agent_core::tags::{self, Dataset};
use agent_core::unit_journals::{Entries, UnitJournal, UnitJournals};
use bytes::Bytes;
use serde_json::Value;
use time::OffsetDateTime;
use tokio::runtime::Handle;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

#[doc(hidden)]
pub mod fuzz;

/// The longest journal entry, as one line of JSON, that is read.
///
/// A longer one is dropped and a gap record sent, so no entry holds more memory than this.
/// `journalctl` prints a field with a control character or invalid UTF-8 as an array of byte
/// values, about 4 bytes a byte, so this lets such a 1 MiB message through.
pub const MAX_ENTRY_BYTES: usize = 4 << 20;

/// The stored cursor of a stream that reads from the oldest entry.
const OLDEST: &[u8] = b"oldest";

/// The position of a stream a log file has the entries of again. Unlike a stream that is
/// forgotten, one that rests keeps its record numbers.
const RESTING: &[u8] = b"resting";

/// Journal cursors begin with the id of the journal file they were taken in.
const CURSOR_PREFIX: &str = "s=";

/// `MESSAGE_ID` of journald's "Suppressed N messages from UNIT".
const MESSAGE_ID_SUPPRESSED: &str = "a596d6fe7bfa4994828e72309e95d61e";

/// `MESSAGE_ID` of journald's "Missed N kernel messages".
const MESSAGE_ID_KERNEL_MISSED: &str = "e9bf28e6e834481bb6f48f548ad13606";

/// How the kernel's audit subsystem reports the events it dropped, as `audit_lost=<total>`.
const AUDIT_LOST_PREFIX: &str = "audit: audit_lost=";

/// The fields journald repeats as `OBJECT_<name>` on an entry it writes about another process,
/// such as "Suppressed N messages from UNIT". `OBJECT_SYSTEMD_UNIT` names the unit suppressed.
const OBJECT_FIELDS: &[&str] = &[
    "_PID",
    "_UID",
    "_GID",
    "_COMM",
    "_EXE",
    "_CMDLINE",
    "_AUDIT_SESSION",
    "_AUDIT_LOGINUID",
    "_SYSTEMD_CGROUP",
    "_SYSTEMD_OWNER_UID",
    "_SYSTEMD_UNIT",
    "_SYSTEMD_USER_UNIT",
    "_SYSTEMD_SLICE",
    "_SYSTEMD_USER_SLICE",
    "_SYSTEMD_INVOCATION_ID",
];

/// One journald source's settings.
#[derive(Debug, Clone)]
pub struct JournaldConfig {
    /// The configured source name.
    pub name: String,
    /// `FIELD=value` matches. An entry is read when it fits any of them, and every entry is
    /// read when there are none.
    pub matches: Vec<String>,
    /// Where a stream with no stored cursor starts.
    pub start: StartSection,
    /// The streams of the sources this one replaces. A stream with no stored cursor goes on from
    /// the earliest position of theirs.
    pub takes_over: Vec<StreamId>,
    /// The discovered service's, where the source reads one service's journal.
    pub dataset: Option<Interned<Dataset>>,
    /// The discovered services whose journals it reads beside its own matches.
    pub unit_journals: Option<UnitJournals>,
    /// The program that prints the journal.
    pub program: OsString,
    /// Stamped on every record.
    pub host: Host,
    /// Stamped on every record.
    pub agent: AgentInfo,
}

impl JournaldConfig {
    /// The settings for `section`, reading through `journalctl` on the path.
    #[must_use]
    pub fn from_section(section: &JournaldSection, host: &Host, agent: &AgentInfo) -> Self {
        Self {
            name: section.name.clone(),
            matches: section.all_matches(),
            start: section.start,
            takes_over: section
                .takes_over
                .iter()
                .map(|name| stream_of(name))
                .collect(),
            dataset: section.dataset,
            unit_journals: section.unit_journals.clone(),
            program: OsString::from("journalctl"),
            host: host.clone(),
            agent: agent.clone(),
        }
    }

    /// Sends what the source reads for `name` in `stream`, with the ids a source of that name
    /// gives.
    fn emitter(
        &self,
        name: &str,
        dataset: Option<Interned<Dataset>>,
        stream: &StreamId,
        ctx: &SourceCtx,
    ) -> Arc<Emitter> {
        let emitter = Emitter::new(
            "journald",
            name,
            stream.clone(),
            dataset.unwrap_or_else(|| tags::sources().journal),
            (&self.host, &self.agent),
            ctx,
        );
        Arc::new(emitter.with_ids_of(stream_of(name)))
    }

    /// Each source replaced read entries of its own, so the earliest position misses none.
    fn taken_over(&self, stored: &StoredCursors) -> Option<Cursor> {
        let read = |old| stored.get(old).filter(|cursor| !rests(cursor));
        let reached = |old| read(old).or_else(|| stored.get(&behind(old)));
        self.takes_over.iter().filter_map(reached).min_by(by_age)
    }
}

/// The stream of the source named `name`.
fn stream_of(name: &str) -> StreamId {
    StreamId(format!("journald:{name}"))
}

/// The position that marks a stream as resting.
pub(crate) const fn resting() -> Cursor {
    Cursor(Bytes::from_static(RESTING))
}

pub(crate) fn rests(cursor: &Cursor) -> bool {
    cursor.0.as_ref() == RESTING
}

/// Where a source that stands in for a file keeps its position behind it, beside `stream`.
pub(crate) fn behind(stream: &StreamId) -> StreamId {
    StreamId(format!("{}/behind", stream.0))
}

/// Reads the systemd journal.
#[derive(Debug, Clone)]
pub struct JournaldSource {
    config: Arc<JournaldConfig>,
    stream: StreamId,
}

impl JournaldSource {
    /// A source for `config`, once its program runs.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::Invalid`] naming the program when it cannot be run.
    pub fn try_new(config: JournaldConfig) -> Result<Self, BuildError> {
        let program = config.program.to_string_lossy().into_owned();
        let invalid = |message: String| BuildError::Invalid {
            name: config.name.clone(),
            message,
        };
        match Command::new(&config.program)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            Ok(status) if status.success() => {}
            Ok(status) => {
                return Err(invalid(format!(
                    "`{program} --version` ended with {status}"
                )));
            }
            Err(e) => {
                return Err(invalid(format!(
                    "`{program}` cannot be run ({e}): the journald source reads the journal \
                     through it"
                )));
            }
        }
        Ok(Self::unchecked(config))
    }

    /// A source for `config`, whether or not its program runs.
    #[must_use]
    pub fn unchecked(config: JournaldConfig) -> Self {
        let stream = stream_of(&config.name);
        Self {
            config: Arc::new(config),
            stream,
        }
    }

    /// The stream every entry is in.
    pub(crate) const fn stream(&self) -> &StreamId {
        &self.stream
    }

    /// The position after the last entry written by `at`.
    pub(crate) async fn position_at(&self, at: SystemTime) -> Result<Cursor, SourceError> {
        let config = Arc::clone(&self.config);
        let stop = CancellationToken::new();
        // A lookup left behind takes its journalctl with it.
        let _stop_on_drop = stop.clone().drop_guard();
        let handle = Handle::current();
        let found =
            tokio::task::spawn_blocking(move || last_by(&config.program, at, &stop, &handle));
        tokio::time::timeout(LOOKUP_LIMIT, found)
            .await
            .map_err(|_| format!("no answer from journalctl within {LOOKUP_LIMIT:?}"))
            .and_then(|found| found.map_err(|e| e.to_string()))
            .and_then(|found| found)
            .map(|position| position.encode())
            .map_err(|message| SourceError {
                source_name: self.config.name.clone(),
                message,
            })
    }
}

impl Source for JournaldSource {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn owns(&self, stream: &StreamId) -> bool {
        *stream == self.stream
    }

    fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
        let run = Run {
            config: Arc::clone(&self.config),
            emit: self
                .config
                .emitter(&self.config.name, self.config.dataset, &self.stream, &ctx),
            units: Units::default(),
            ctx,
            position: Position::Oldest,
            resumed_at: None,
            oversize_sent: 0,
            oversize_seen: 0,
            audit_lost: None,
        };
        let handle = Handle::current();
        tokio::task::spawn_blocking(move || run.run(&handle))
    }
}

/// How long the whole journal waits for the first look for services, so it reads their entries
/// from its first run of `journalctl`.
const SERVICES_LIMIT: Duration = Duration::from_secs(30);

/// How long a lookup of a position may take.
const LOOKUP_LIMIT: Duration = Duration::from_mins(1);

/// The position after the last entry `program` shows written by `at`.
///
/// `-r` makes every systemd look back from `at`. Without it an older one takes the journal's last
/// entry and then leaves it out as too new.
fn last_by(
    program: &OsStr,
    at: SystemTime,
    stop: &CancellationToken,
    handle: &Handle,
) -> Result<Position, String> {
    let at = at
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let mut command = Command::new(program);
    command
        .args(["-q", "--no-pager", "-r", "-n", "1", "-o", "json"])
        .arg(format!(
            "--until=@{}.{:06}",
            at.as_secs(),
            at.subsec_micros()
        ));
    let (entry, ended) = answer(&mut command, stop, handle)?;
    if !ended.success {
        return Err(format!("journalctl ended with {}", ended.text));
    }
    match entry.split(|&b| b == b'\n').next() {
        None | Some([]) => Ok(Position::Oldest),
        Some(line) => Ok(Position::After(parse_entry(line)?.cursor)),
    }
}

/// What `command` prints until it ends, or is killed when `stop` is cancelled.
fn answer(
    command: &mut Command,
    stop: &CancellationToken,
    handle: &Handle,
) -> Result<(Vec<u8>, Ended), String> {
    let (running, mut stdout) = Running::spawn(command, stop, handle)
        .map_err(|e| format!("cannot run `{}`: {e}", command.get_program().display()))?;
    let mut printed = Vec::new();
    let read = stdout.read_to_end(&mut printed);
    let ended = running.finish();
    read.map_err(|e| format!("cannot read journalctl's output: {e}"))?;
    Ok((printed, ended))
}

/// [`answer`], which fails when `command` takes longer than `limit` and closes at `shutdown`.
fn answer_within(
    command: &mut Command,
    limit: Duration,
    shutdown: &CancellationToken,
    handle: &Handle,
) -> Result<(Vec<u8>, Ended), Halt> {
    let stop = shutdown.child_token();
    let late = stop.clone();
    let timer = handle.spawn(async move {
        tokio::time::sleep(limit).await;
        late.cancel();
    });
    let answered = answer(command, &stop, handle);
    timer.abort();
    match answered.map_err(Halt::Failed)? {
        (_, ended) if !ended.success && shutdown.is_cancelled() => Err(Halt::Closed),
        (_, ended) if !ended.success && stop.is_cancelled() => Err(Halt::Failed(format!(
            "no answer from journalctl within {limit:?}"
        ))),
        answered => Ok(answered),
    }
}

/// Where reading resumes.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Position {
    /// The first entry the journal holds.
    Oldest,
    /// The entry after the one this cursor names.
    After(String),
}

impl Position {
    fn encode(&self) -> Cursor {
        match self {
            Self::Oldest => Cursor(Bytes::from_static(OLDEST)),
            Self::After(cursor) => Cursor(Bytes::copy_from_slice(cursor.as_bytes())),
        }
    }

    /// The position a stored cursor holds, or its text when it holds none.
    fn decode(cursor: &Cursor) -> Result<Self, String> {
        if cursor.0.as_ref() == OLDEST {
            return Ok(Self::Oldest);
        }
        match std::str::from_utf8(&cursor.0) {
            Ok(text) if text.starts_with(CURSOR_PREFIX) => Ok(Self::After(text.to_owned())),
            _ => Err(String::from_utf8_lossy(&cursor.0).into_owned()),
        }
    }

    fn text(&self) -> &str {
        match self {
            Self::Oldest => "oldest",
            Self::After(cursor) => cursor,
        }
    }
}

/// When the entry `cursor` names was logged, in microseconds since the epoch. A cursor that
/// doesn't say is taken as the oldest.
pub(crate) fn logged_at(cursor: &Cursor) -> u64 {
    hex_field(cursor, "t=").unwrap_or_default()
}

/// Which of two entries the journal took first. Their numbers say so where they are of one
/// sequence, as a clock can be set back and two entries can share a microsecond.
fn by_age(a: &Cursor, b: &Cursor) -> Ordering {
    let sequence = |cursor| field(cursor, "s=");
    match (hex_field(a, "i="), hex_field(b, "i=")) {
        (Some(a_no), Some(b_no)) if sequence(a) == sequence(b) => a_no.cmp(&b_no),
        _ => logged_at(a).cmp(&logged_at(b)),
    }
}

fn field<'a>(cursor: &'a Cursor, name: &str) -> Option<&'a str> {
    let text = std::str::from_utf8(&cursor.0).ok()?;
    text.split(';').find_map(|field| field.strip_prefix(name))
}

fn hex_field(cursor: &Cursor, name: &str) -> Option<u64> {
    u64::from_str_radix(field(cursor, name)?, 16).ok()
}

/// Which entries one run of `journalctl` reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// Those the journal holds, of every boot.
    Held,
    /// Those of the current boot, and each new one as it comes.
    Follow,
}

/// The discovered services whose journals a run reads.
#[derive(Default)]
struct Units {
    each: Vec<UnitReader>,
    /// The place in `each` of the service each systemd unit is of.
    by_name: HashMap<String, usize>,
    matches: Vec<String>,
}

/// How a service's entries are sent.
struct UnitReader {
    emit: Arc<Emitter>,
    dataset: Option<Interned<Dataset>>,
    entries: Entries,
}

impl Units {
    /// The service `event` is of: that of its unit, or of the unit whose messages journald says it
    /// suppressed.
    fn of(&self, event: &Value) -> Option<&UnitReader> {
        if self.each.is_empty() {
            return None;
        }
        let field = |name: &str| event.get(name).and_then(Value::as_str);
        let unit = match (field("_TRANSPORT"), field("MESSAGE_ID")) {
            (Some("driver"), Some(MESSAGE_ID_SUPPRESSED)) => field("OBJECT_SYSTEMD_UNIT"),
            _ => field("_SYSTEMD_UNIT"),
        };
        self.each.get(*self.by_name.get(unit?)?)
    }
}

struct Run {
    config: Arc<JournaldConfig>,
    emit: Arc<Emitter>,
    units: Units,
    ctx: SourceCtx,
    /// After the last entry sent.
    position: Position,
    /// The entry a run of `journalctl` was started at, until its first entry is read.
    resumed_at: Option<String>,
    /// Oversize entries reported since `position`, and those this run of `journalctl` has
    /// printed since it, which it may print again.
    oversize_sent: u64,
    oversize_seen: u64,
    /// The kernel's `audit_lost` total in the boot last seen, to tell how much more was lost.
    audit_lost: Option<(String, u64)>,
}

impl Run {
    fn run(mut self, handle: &Handle) -> Result<(), SourceError> {
        let ran = self.follow(handle);
        Halt::end(ran, &self.config.name)
    }

    fn follow(&mut self, handle: &Handle) -> Result<(), Halt> {
        let shutdown = self.ctx.shutdown.clone();
        // Before any wait, or an entry logged in it is before the start.
        self.position = self.starting_position(handle)?;
        let Some(mut journals) = self.config.unit_journals.as_ref().map(UnitJournals::follow)
        else {
            return self.read_on(&shutdown, handle);
        };
        let looked = handle.block_on(async {
            tokio::select! {
                () = shutdown.cancelled() => Ok(()),
                looked = tokio::time::timeout(SERVICES_LIMIT, journals.looked()) => looked,
            }
        });
        // Read again from here once a look ends, for what the services logged below this level.
        let mut unlooked = looked.is_err().then(|| self.position.clone());
        if unlooked.is_some() {
            tracing::warn!(source = %self.config.name, "looking for services takes over {SERVICES_LIMIT:?}; reading the journal without their rules until it ends");
        }
        if shutdown.is_cancelled() {
            return Ok(());
        }
        while !shutdown.is_cancelled() {
            let now = journals.now();
            if !now.is_empty()
                && let Some(start) = unlooked.take()
            {
                self.go_back(start);
                self.send(None, &self.position)?;
            }
            self.take_units(&now, handle)?;
            // A change ends this run of journalctl, and the next one goes on from its position.
            let stop = shutdown.child_token();
            let (mut next, ending) = (journals.clone(), stop.clone());
            let watcher = handle.spawn(async move {
                tokio::select! {
                    () = next.changed() => ending.cancel(),
                    () = ending.cancelled() => {}
                }
            });
            let read = self.read_on(&stop, handle);
            watcher.abort();
            if read.is_err() || !stop.is_cancelled() {
                return read;
            }
        }
        Ok(())
    }

    /// Reads the journals of `units` from here on.
    fn take_units(&mut self, units: &[UnitJournal], handle: &Handle) -> Result<(), Halt> {
        let before = std::mem::take(&mut self.units);
        for unit in units {
            let place = self.units.each.len();
            for name in &unit.units {
                let known = self.units.by_name.entry(name.clone());
                known.or_insert(place);
                self.units.matches.push(format!("_SYSTEMD_UNIT={name}"));
            }
            let reader = UnitReader {
                emit: self
                    .config
                    .emitter(&unit.name, unit.dataset, &self.emit.stream, &self.ctx),
                dataset: unit.dataset,
                entries: unit.entries.clone(),
            };
            self.take_over(&stream_of(&unit.name), &reader, handle)?;
            self.units.each.push(reader);
        }
        if self.units.matches != before.matches {
            // Those reported may not be printed again, and the next one is not one of them.
            self.oversize_sent = 0;
        }
        Ok(())
    }

    /// Goes back to where a source of the service's own had read to in `own`, where that is behind
    /// this one, then forgets it. The pipeline takes the two in that order, so a crash between
    /// them reads the entries again.
    fn take_over(
        &mut self,
        own: &StreamId,
        unit: &UnitReader,
        handle: &Handle,
    ) -> Result<(), Halt> {
        let Some(from) = self.ctx.stored.get(own) else {
            return Ok(());
        };
        if !rests(&from) && by_age(&from, &self.position.encode()).is_lt() {
            let (position, gap) = self.reach(&from, &unit.emit, handle)?;
            self.go_back(position);
            let gap = gap.and_then(|gap| unit.entries.kept(gap));
            unit.emit.send(gap, self.position.encode())?;
        }
        let forget = Envelope {
            stream: own.clone(),
            record: None,
            cursor: Cursor::forget(),
            start_no: self.ctx.registry.next_start(),
        };
        let sent = self.ctx.out.blocking_send(forget);
        sent.map_err(|_| Halt::Closed)
    }

    /// Reads again from `position`, an earlier one.
    fn go_back(&mut self, position: Position) {
        (self.position, self.oversize_sent) = (position, 0);
        // The totals of the kernel's losses come again too, from a lower one.
        self.audit_lost = None;
    }

    /// Sends the entries after `position` until `stop`.
    fn read_on(&mut self, stop: &CancellationToken, handle: &Handle) -> Result<(), Halt> {
        self.read(Reach::Held, stop, handle)?;
        if stop.is_cancelled() {
            return Ok(());
        }
        self.read(Reach::Follow, stop, handle)
    }

    /// Sends the entries after `position` that `reach` takes in.
    fn read(
        &mut self,
        reach: Reach,
        stop: &CancellationToken,
        handle: &Handle,
    ) -> Result<(), Halt> {
        let mut command = self.journalctl();
        let matches = [&*self.config.matches, &*self.units.matches].concat();
        command.args(read_arguments(reach, &self.position, &matches));
        self.resumed_at = match &self.position {
            Position::Oldest => None,
            Position::After(cursor) => Some(cursor.clone()),
        };
        self.oversize_seen = 0;
        let (running, mut stdout) =
            Running::spawn(&mut command, stop, handle).map_err(|e| self.cannot_run(&e))?;
        let outcome = self.forward(&mut stdout);
        let ended = running.finish();
        outcome?;
        if stop.is_cancelled() || (reach == Reach::Held && ended.success) {
            return Ok(());
        }
        Err(Halt::Failed(format!(
            "journalctl ended with {}",
            ended.text
        )))
    }

    /// Where reading starts. Fixes the starting point of a stream with no cursor and sends it
    /// as a position marker, and sends a gap record for a cursor the journal no longer holds.
    fn starting_position(&self, handle: &Handle) -> Result<Position, Halt> {
        let own = self.ctx.cursors.get(&self.emit.stream);
        let own = own.filter(|cursor| !rests(cursor));
        let taken = match own {
            Some(_) => None,
            None => self.config.taken_over(&self.ctx.stored),
        };
        let Some(stored) = own.or(taken.as_ref()) else {
            let position = match self.config.start {
                StartSection::Now => self
                    .journal_tail(handle)?
                    .map_or(Position::Oldest, Position::After),
                StartSection::Oldest => Position::Oldest,
            };
            self.send(None, &position)?;
            return Ok(position);
        };
        let (position, gap) = self.reach(stored, &self.emit, handle)?;
        if gap.is_some() || taken.is_some() {
            self.send(gap, &position)?;
        }
        Ok(position)
    }

    /// The position `stored` holds. For one the journal no longer holds, the oldest entry and the
    /// gap record that says so.
    fn reach(
        &self,
        stored: &Cursor,
        emit: &Emitter,
        handle: &Handle,
    ) -> Result<(Position, Option<Record>), Halt> {
        let lost = match Position::decode(stored) {
            Ok(Position::After(cursor)) if !self.holds(&cursor, handle)? => cursor,
            Ok(position) => return Ok((position, None)),
            Err(lost) => lost,
        };
        let gap = emit.gap(
            "cursor_missing",
            &format!("possible gap in the journal: the stored cursor {lost} is no longer held"),
            &lost,
            serde_json::json!({ "lost_after_cursor": lost }),
        );
        Ok((Position::Oldest, Some(gap)))
    }

    fn journalctl(&self) -> Command {
        let mut command = Command::new(&self.config.program);
        command.args(["-q", "--no-pager"]).stdin(Stdio::null());
        command
    }

    fn cannot_run(&self, error: &io::Error) -> Halt {
        Halt::Failed(format!(
            "cannot run `{}`: {error}",
            self.config.program.to_string_lossy()
        ))
    }

    /// The cursor of the newest entry, or none when the journal has no entries.
    fn journal_tail(&self, handle: &Handle) -> Result<Option<String>, Halt> {
        let mut command = self.journalctl();
        command.args(["-n", "0", "--show-cursor"]);
        let (printed, ended) =
            answer_within(&mut command, LOOKUP_LIMIT, &self.ctx.shutdown, handle)?;
        if !ended.success {
            return Err(failure(&ended));
        }
        Ok(String::from_utf8_lossy(&printed)
            .lines()
            .find_map(|line| line.strip_prefix("-- cursor: "))
            .map(str::to_owned))
    }

    /// Whether the journal still holds the entry `cursor` names.
    fn holds(&self, cursor: &str, handle: &Handle) -> Result<bool, Halt> {
        let mut command = self.journalctl();
        command.args(["-n", "1", "-o", "json"]);
        command.arg(format!("--cursor={cursor}"));
        let (printed, ended) =
            answer_within(&mut command, LOOKUP_LIMIT, &self.ctx.shutdown, handle)?;
        if ended.success {
            return Ok(first_entry_is(&printed, cursor));
        }
        if ended.text.contains("cursor") {
            return Ok(false);
        }
        Err(failure(&ended))
    }

    /// Sends every entry `stdout` carries, until it closes.
    fn forward(&mut self, reader: &mut BufReader<ChildStdout>) -> Result<(), Halt> {
        let mut line = Vec::new();
        loop {
            match read_capped_line(reader, &mut line, MAX_ENTRY_BYTES) {
                Ok(Line::End) => return Ok(()),
                Ok(Line::Complete) => self.entry(&line)?,
                Ok(Line::TooLong) => self.oversize()?,
                Err(e) => return Err(Halt::Failed(format!("reading journalctl: {e}"))),
            }
        }
    }

    fn entry(&mut self, line: &[u8]) -> Result<(), Halt> {
        let entry = match parse_entry(line) {
            Ok(entry) => entry,
            Err(why) => {
                tracing::warn!(
                    source = %self.config.name,
                    "skipping a line journalctl printed: {why}"
                );
                self.emit.stats.note_read();
                self.emit.stats.note_dropped();
                self.emit
                    .stats
                    .note_error(&format!("skipping a line journalctl printed: {why}"));
                return Ok(());
            }
        };
        if self.resumed_at.take().as_ref() == Some(&entry.cursor) {
            return Ok(());
        }
        let (emit, dataset, entries) = match self.units.of(&entry.event) {
            Some(unit) => (&unit.emit, unit.dataset, unit.entries.clone()),
            None => (&self.emit, self.config.dataset, Entries::Filtered(None)),
        };
        let emit = Arc::clone(emit);
        emit.stats.note_read();
        if let Some(gap) = self.upstream_gap(&entry, &emit) {
            // Sent at the position before the entry, so a crash between the two replays both and
            // the gap, which keeps its id, is not lost.
            emit.send(entries.kept(gap), self.position.encode())?;
        }
        let id = emit.id(&[entry.cursor.as_bytes()]);
        let dataset = tags::journal(&entry.event, dataset);
        let record = emit.record(id, entry.time, entry.event).tagged(dataset);
        let record = entries.kept(record);
        self.position = Position::After(entry.cursor);
        (self.oversize_sent, self.oversize_seen) = (0, 0);
        emit.send(record, self.position.encode())
    }

    /// The gap record for the loss `entry` reports, if it reports one.
    fn upstream_gap(&mut self, entry: &Entry, emit: &Emitter) -> Option<Record> {
        let loss = upstream_loss(&entry.event)?;
        // The dataset the lost entries would have had, where that isn't the source's own.
        let dataset = match &loss {
            Loss::AuditLost { .. } => Some(tags::sources().journal_audit),
            Loss::Suppressed { unit, .. } if unit.as_deref() == Some("sysmon.service") => {
                Some(tags::sources().journal_sysmon)
            }
            _ => None,
        };
        let (reason, message, detail) = match loss {
            Loss::Suppressed { unit, count } => {
                let what = match (&unit, count) {
                    (Some(unit), Some(count)) => format!("{count} messages from {unit}"),
                    (Some(unit), None) => format!("messages from {unit}"),
                    (None, Some(count)) => format!("{count} messages"),
                    (None, None) => "messages".to_owned(),
                };
                (
                    "journal_rate_limited",
                    format!("possible gap in the journal: journald suppressed {what}"),
                    serde_json::json!({ "unit": unit, "lost_count": count }),
                )
            }
            Loss::KernelMissed { count } => (
                "kernel_messages_missed",
                format!(
                    "possible gap in the journal: journald missed {} kernel messages",
                    count.map_or_else(|| "some".to_owned(), |n| n.to_string())
                ),
                serde_json::json!({ "lost_count": count }),
            ),
            Loss::AuditLost { total } => {
                let count = self.audit_lost_since_last(entry, total);
                if count == Some(0) {
                    return None;
                }
                (
                    "audit_events_lost",
                    format!(
                        "possible gap in the audit log: the kernel has lost {total} audit events since boot"
                    ),
                    serde_json::json!({ "lost_total": total, "lost_count": count }),
                )
            }
        };
        let mut gap = emit.gap(reason, &message, &entry.cursor, detail);
        if let Some(fields) = gap.event.as_object_mut() {
            fields.insert("lost_before_cursor".into(), entry.cursor.clone().into());
            fields.retain(|_, value| !value.is_null());
        }
        gap.time = entry.time.or(gap.time);
        if let Some(dataset) = dataset {
            gap = gap.tagged(dataset);
        }
        Some(gap)
    }

    /// How many audit events the kernel lost since the last total seen in this boot, when one
    /// was seen. A total that fell was reset by `auditctl --reset-lost`, so all of it is new.
    fn audit_lost_since_last(&mut self, entry: &Entry, total: u64) -> Option<u64> {
        let boot = entry
            .event
            .get("_BOOT_ID")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let count = match &self.audit_lost {
            Some((last_boot, last)) if last_boot == boot => {
                Some(if total >= *last { total - last } else { total })
            }
            _ => None,
        };
        self.audit_lost = Some((boot.to_owned(), total));
        count
    }

    fn oversize(&mut self) -> Result<(), Halt> {
        self.oversize_seen += 1;
        if self.oversize_seen <= self.oversize_sent {
            return Ok(());
        }
        self.oversize_sent = self.oversize_seen;
        self.emit.stats.note_read();
        self.emit.stats.note_dropped();
        let after = self.position.text();
        // Each loss after one position needs an id of its own, or a receiver counts them as one.
        let lost = match self.oversize_seen {
            1 => after.to_owned(),
            n => format!("{after}#{n}"),
        };
        let gap = self.emit.gap(
            "entry_too_long",
            &format!("a journal entry over {MAX_ENTRY_BYTES} bytes was dropped after {after}"),
            &lost,
            serde_json::json!({ "lost_after_cursor": after }),
        );
        self.send(Some(gap), &self.position)
    }

    fn send(&self, record: Option<Record>, position: &Position) -> Result<(), Halt> {
        self.emit.send(record, position.encode())
    }
}

fn failure(ended: &Ended) -> Halt {
    Halt::Failed(format!("journalctl ended with {}", ended.text))
}

/// `journalctl` arguments for the entries `reach` takes in from `position` on.
///
/// `--cursor` prints the entry it names, or the next one that fits the matches. `--after-cursor`
/// skips one entry more than that on systemd before 256, so an entry named by a cursor the
/// matches leave out would cost the first entry they take in.
fn read_arguments(reach: Reach, position: &Position, matches: &[String]) -> Vec<String> {
    let mut args: Vec<String> = ["-o", "json", "--all", "-n", "all"]
        .map(str::to_owned)
        .into();
    if reach == Reach::Follow {
        args.push("-f".to_owned());
    }
    if let Position::After(cursor) = position {
        args.push(format!("--cursor={cursor}"));
    }
    args.extend(match_arguments(matches));
    args
}

/// `journalctl` arguments for `matches`, joined with `+` so an entry fits any of them.
///
/// A match on a field journald copies to an `OBJECT_` twin also reads journald's "Suppressed N
/// messages" entry about what the match selects. That entry is written by journald itself, so
/// the match alone would never see it.
fn match_arguments(matches: &[String]) -> Vec<String> {
    let mut args = Vec::with_capacity(matches.len() * 4);
    let mut join = |terms: &[&str]| {
        if !args.is_empty() {
            args.push("+".to_owned());
        }
        args.extend(terms.iter().map(|term| (*term).to_owned()));
    };
    for entry in matches {
        join(&[entry]);
    }
    for entry in matches {
        let object = entry
            .split_once('=')
            .filter(|(field, _)| OBJECT_FIELDS.contains(field))
            .map(|(field, value)| format!("OBJECT{field}={value}"));
        if let Some(object) = object {
            join(&[&format!("MESSAGE_ID={MESSAGE_ID_SUPPRESSED}"), &object]);
        }
    }
    args
}

/// Loss that happened before the agent read anything, as the journal reports it.
#[derive(Debug, PartialEq, Eq)]
enum Loss {
    /// journald dropped messages from `unit` for going over its rate limit.
    Suppressed {
        unit: Option<String>,
        count: Option<u64>,
    },
    /// journald missed kernel messages: the kernel's ring buffer wrapped before it read them.
    KernelMissed { count: Option<u64> },
    /// The kernel's audit subsystem has lost `total` events since boot.
    AuditLost { total: u64 },
}

/// The loss `event` reports, if it reports one. journald's own messages carry
/// `_TRANSPORT=driver` and the kernel's `_TRANSPORT=kernel`, which a client can't set, so a
/// process that writes the same words is not taken for either.
fn upstream_loss(event: &Value) -> Option<Loss> {
    let field = |name: &str| event.get(name).and_then(Value::as_str);
    let message = field("MESSAGE").unwrap_or_default();
    match (field("_TRANSPORT")?, field("MESSAGE_ID")) {
        ("driver", Some(MESSAGE_ID_SUPPRESSED)) => {
            let from_message = message
                .strip_prefix("Suppressed ")
                .and_then(|rest| rest.split_once(" messages from "));
            let count = field("N_DROPPED")
                .and_then(|n| n.parse().ok())
                .or_else(|| from_message.and_then(|(n, _)| n.parse().ok()));
            let unit = field("OBJECT_SYSTEMD_UNIT")
                .or_else(|| from_message.map(|(_, unit)| unit))
                .filter(|unit| !unit.is_empty() && *unit != "n/a")
                .map(str::to_owned);
            Some(Loss::Suppressed { unit, count })
        }
        ("driver", Some(MESSAGE_ID_KERNEL_MISSED)) => {
            let count = field("N_DROPPED").and_then(|n| n.parse().ok()).or_else(|| {
                message
                    .strip_prefix("Missed ")?
                    .strip_suffix(" kernel messages")?
                    .parse()
                    .ok()
            });
            Some(Loss::KernelMissed { count })
        }
        ("kernel", _) => {
            let rest = message.strip_prefix(AUDIT_LOST_PREFIX)?;
            let digits = rest.split(|c: char| !c.is_ascii_digit()).next()?;
            Some(Loss::AuditLost {
                total: digits.parse().ok()?,
            })
        }
        _ => None,
    }
}

/// Whether the first line of `output`, the first entry `--cursor` printed, is the entry
/// `cursor` names. When the cursor is gone the journal prints the nearest entry instead.
fn first_entry_is(output: &[u8], cursor: &str) -> bool {
    output
        .split(|&b| b == b'\n')
        .next()
        .and_then(|line| parse_entry(line).ok())
        .is_some_and(|entry| entry.cursor == cursor)
}

/// One journal entry.
struct Entry {
    cursor: String,
    time: Option<OffsetDateTime>,
    event: Value,
}

/// The entry on one line of `journalctl -o json`.
fn parse_entry(line: &[u8]) -> Result<Entry, String> {
    let Value::Object(mut fields) =
        serde_json::from_slice(line).map_err(|e| format!("not JSON: {e}"))?
    else {
        return Err("not a JSON object".into());
    };
    let cursor = fields
        .get("__CURSOR")
        .and_then(Value::as_str)
        .filter(|cursor| !cursor.is_empty())
        .ok_or("no __CURSOR")?
        .to_owned();
    let time = fields
        .get("__REALTIME_TIMESTAMP")
        .and_then(Value::as_str)
        .and_then(|micros| micros.parse::<i64>().ok())
        .and_then(|micros| {
            OffsetDateTime::from_unix_timestamp_nanos(i128::from(micros) * 1_000).ok()
        });
    for value in fields.values_mut() {
        if value.is_array() {
            *value = readable(value.take());
        }
    }
    Ok(Entry {
        cursor,
        time,
        event: Value::Object(fields),
    })
}

/// A field `journalctl` printed as an array of byte values, because it is not text, as a
/// string. Other values are left as they are.
fn readable(value: Value) -> Value {
    match value {
        Value::Array(items) if is_bytes(&items) => {
            let bytes: Vec<u8> = items
                .iter()
                .filter_map(|item| item.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect();
            Value::String(String::from_utf8_lossy_owned(bytes))
        }
        Value::Array(items) => Value::Array(items.into_iter().map(readable).collect()),
        other => other,
    }
}

fn is_bytes(items: &[Value]) -> bool {
    !items.is_empty()
        && items
            .iter()
            .all(|item| item.as_u64().is_some_and(|n| u8::try_from(n).is_ok()))
}

#[cfg(test)]
mod tests {
    use agent_core::filter::RecordFilter;

    use super::*;

    const ENTRY: &str = r#"{"__CURSOR":"s=a;i=1;b=b;m=1;t=1;x=1","__REALTIME_TIMESTAMP":"1795227121796318","MESSAGE":"session closed","PRIORITY":"6","_SYSTEMD_UNIT":"cron.service","_PID":"727767","SYSLOG_IDENTIFIER":"CRON","_HOSTNAME":"host1"}"#;

    #[test]
    fn an_entry_keeps_its_fields_by_name_and_takes_its_time_from_the_journal() {
        let entry = parse_entry(ENTRY.as_bytes()).unwrap();
        assert_eq!(entry.cursor, "s=a;i=1;b=b;m=1;t=1;x=1");
        assert_eq!(
            entry.time,
            OffsetDateTime::from_unix_timestamp_nanos(1_795_227_121_796_318_000).ok()
        );
        for (name, value) in [
            ("MESSAGE", "session closed"),
            ("PRIORITY", "6"),
            ("_SYSTEMD_UNIT", "cron.service"),
            ("_PID", "727767"),
            ("SYSLOG_IDENTIFIER", "CRON"),
            ("_HOSTNAME", "host1"),
        ] {
            assert_eq!(entry.event[name], value, "{name}");
        }
    }

    #[test]
    fn a_field_that_is_not_text_becomes_a_string_and_repeated_fields_stay_a_list() {
        let line = r#"{"__CURSOR":"s=a","MESSAGE":[104,105,255],"UNIT":["a.service","b.service"],"BIN":[[72,105],"x"],"EMPTY":[],"BIG":null,"N":[300]}"#;
        let event = parse_entry(line.as_bytes()).unwrap().event;
        assert_eq!(event["MESSAGE"], "hi\u{fffd}");
        assert_eq!(event["UNIT"], serde_json::json!(["a.service", "b.service"]));
        assert_eq!(event["BIN"], serde_json::json!(["Hi", "x"]));
        assert_eq!(event["EMPTY"], serde_json::json!([]));
        assert_eq!(event["BIG"], Value::Null);
        assert_eq!(event["N"], serde_json::json!([300]), "300 is not a byte");
    }

    #[test]
    fn a_line_that_is_not_an_entry_is_refused_and_a_bad_time_is_left_unset() {
        for (line, why) in [
            ("", "not JSON"),
            ("-- cursor: s=a", "not JSON"),
            ("[1]", "not a JSON object"),
            (r#"{"MESSAGE":"x"}"#, "no __CURSOR"),
            (r#"{"__CURSOR":""}"#, "no __CURSOR"),
            (r#"{"__CURSOR":5}"#, "no __CURSOR"),
        ] {
            let error = parse_entry(line.as_bytes()).err().unwrap();
            assert!(error.contains(why), "{line}: {error}");
        }
        for stamp in [r#""soon""#, "7", r#""99999999999999999999999""#] {
            let line = format!(r#"{{"__CURSOR":"s=a","__REALTIME_TIMESTAMP":{stamp}}}"#);
            assert_eq!(parse_entry(line.as_bytes()).unwrap().time, None, "{stamp}");
        }
    }

    #[test]
    fn matches_are_joined_with_plus_so_an_entry_fits_any_of_them() {
        let args =
            |m: &[&str]| match_arguments(&m.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
        assert_eq!(args(&[]), Vec::<String>::new());
        assert_eq!(args(&["A=1"]), ["A=1"]);
        assert_eq!(
            args(&["A=1", "B=2", "A=3"]),
            ["A=1", "+", "B=2", "+", "A=3"]
        );
    }

    #[test]
    fn a_unit_match_also_reads_what_journald_suppressed_for_that_unit() {
        let args =
            |m: &[&str]| match_arguments(&m.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
        assert_eq!(
            args(&["_SYSTEMD_UNIT=nginx.service", "SYSLOG_FACILITY=4"]),
            [
                "_SYSTEMD_UNIT=nginx.service",
                "+",
                "SYSLOG_FACILITY=4",
                "+",
                "MESSAGE_ID=a596d6fe7bfa4994828e72309e95d61e",
                "OBJECT_SYSTEMD_UNIT=nginx.service",
            ],
            "the unit has an OBJECT_ twin and the facility has none"
        );
    }

    #[test]
    fn everything_held_is_read_without_following_and_both_runs_start_at_the_cursor() {
        let matches = ["A=1".to_owned()];
        let after = Position::After("s=a;i=1".into());
        let head = ["-o", "json", "--all", "-n", "all"];
        for (reach, position, tail) in [
            (Reach::Held, &Position::Oldest, vec!["A=1"]),
            (Reach::Held, &after, vec!["--cursor=s=a;i=1", "A=1"]),
            (Reach::Follow, &Position::Oldest, vec!["-f", "A=1"]),
            (Reach::Follow, &after, vec!["-f", "--cursor=s=a;i=1", "A=1"]),
        ] {
            assert_eq!(
                read_arguments(reach, position, &matches),
                [head.to_vec(), tail].concat(),
                "{reach:?} {position:?}"
            );
        }
    }

    #[test]
    fn the_entry_resumed_at_is_dropped_only_when_it_comes_first() {
        let first = r#"{"__CURSOR":"s=a;i=1"}"#;
        let other = r#"{"__CURSOR":"s=a;i=2"}"#;
        for (lines, kept) in [
            (vec![first, other], vec!["s=a;i=2"]),
            (vec![other, first], vec!["s=a;i=2", "s=a;i=1"]),
        ] {
            let (mut run, mut receiver) = run(Position::After("s=a;i=1".into()));
            run.resumed_at = Some("s=a;i=1".into());
            for line in lines {
                run.entry(line.as_bytes()).unwrap();
            }
            let cursors: Vec<Bytes> = sent(&mut receiver)
                .into_iter()
                .map(|e| e.cursor.0)
                .collect();
            assert_eq!(cursors, kept);
        }
    }

    #[test]
    fn each_oversize_entry_is_one_gap_with_an_id_of_its_own_however_often_it_is_printed() {
        let (mut run, mut receiver) = run(Position::After("s=a;i=1".into()));
        let mut read_twice = || {
            run.oversize_seen = 0;
            run.oversize().unwrap();
            run.oversize().unwrap();
            sent(&mut receiver)
                .into_iter()
                .map(|e| e.record.unwrap().id)
                .collect::<Vec<_>>()
        };
        let ids = read_twice();
        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1], "two losses are not one");
        assert_eq!(
            read_twice(),
            Vec::<String>::new(),
            "the second run of journalctl prints them again"
        );
    }

    /// What journald 259 wrote when `user@1000.service` went over its rate limit.
    const SUPPRESSED: &str = r#"{"__CURSOR":"s=64ef;i=140d15;b=d571;m=9d5d;t=65e6;x=2d8d","__REALTIME_TIMESTAMP":"1792617235229574","_TRANSPORT":"driver","_BOOT_ID":"d571585ee8714543b1a43a3979a59f84","_SYSTEMD_UNIT":"systemd-journald.service","MESSAGE":"Suppressed 133323 messages from user@1000.service","MESSAGE_ID":"a596d6fe7bfa4994828e72309e95d61e","N_DROPPED":"133323","OBJECT_SYSTEMD_UNIT":"user@1000.service","OBJECT_PID":"11242"}"#;

    fn event(json: &str) -> Value {
        parse_entry(json.as_bytes()).unwrap().event
    }

    fn kernel(message: &str, boot: &str) -> String {
        let message = serde_json::to_string(message).unwrap();
        format!(
            r#"{{"__CURSOR":"s=a;i={n}","_TRANSPORT":"kernel","_BOOT_ID":"{boot}","MESSAGE":{message}}}"#,
            n = message.len()
        )
    }

    #[test]
    fn the_losses_the_journal_reports_are_told_from_ordinary_entries() {
        let suppressed = Loss::Suppressed {
            unit: Some("user@1000.service".into()),
            count: Some(133_323),
        };
        assert_eq!(upstream_loss(&event(SUPPRESSED)), Some(suppressed));

        let without_fields = r#"{"__CURSOR":"s=a","_TRANSPORT":"driver","MESSAGE_ID":"a596d6fe7bfa4994828e72309e95d61e","MESSAGE":"Suppressed 12 messages from cron.service"}"#;
        assert_eq!(
            upstream_loss(&event(without_fields)),
            Some(Loss::Suppressed {
                unit: Some("cron.service".into()),
                count: Some(12)
            }),
            "the count and unit come from the text when the fields are missing"
        );
        let no_unit = without_fields.replace("cron.service", "n/a");
        assert_eq!(
            upstream_loss(&event(&no_unit)),
            Some(Loss::Suppressed {
                unit: None,
                count: Some(12)
            })
        );

        let missed = r#"{"__CURSOR":"s=a","_TRANSPORT":"driver","MESSAGE_ID":"e9bf28e6e834481bb6f48f548ad13606","MESSAGE":"Missed 47 kernel messages"}"#;
        assert_eq!(
            upstream_loss(&event(missed)),
            Some(Loss::KernelMissed { count: Some(47) })
        );

        let audit = kernel(
            "audit: audit_lost=1500 audit_rate_limit=0 audit_backlog_limit=8192",
            "b",
        );
        assert_eq!(
            upstream_loss(&event(&audit)),
            Some(Loss::AuditLost { total: 1500 })
        );

        for (what, line) in [
            (
                "a client forging the id",
                SUPPRESSED.replace("driver", "journal"),
            ),
            (
                "no transport",
                SUPPRESSED.replace(r#""_TRANSPORT":"driver","#, ""),
            ),
            (
                "another audit line",
                kernel("audit: backlog limit exceeded", "b"),
            ),
            (
                "a backlog warning",
                kernel("audit: audit_backlog=9 > audit_backlog_limit=8", "b"),
            ),
            (
                "a client writing the kernel's words",
                kernel("audit: audit_lost=9", "b").replace("kernel", "syslog"),
            ),
            (
                "an audit_lost with no number",
                kernel("audit: audit_lost=x", "b"),
            ),
            ("an ordinary entry", ENTRY.to_owned()),
        ] {
            assert_eq!(upstream_loss(&event(&line)), None, "{what}");
        }
    }

    fn run(
        position: Position,
    ) -> (
        Run,
        tokio::sync::mpsc::Receiver<agent_core::source::Envelope>,
    ) {
        let host = Host {
            id: None,
            name: "h".into(),
            os: "linux".into(),
            via: None,
        };
        let agent = AgentInfo {
            version: "0".into(),
            id: "a".into(),
        };
        let section = JournaldSection {
            name: "journal".into(),
            matches: Vec::new(),
            units: Vec::new(),
            start: StartSection::Now,
            filters: Vec::new(),
            in_place_of: None,
            takes_over: Vec::new(),
            dataset: None,
            unit_journals: None,
        };
        let (out, receiver) = tokio::sync::mpsc::channel(16);
        let ctx = SourceCtx {
            cursors: agent_core::cursor::Cursors::new(),
            stored: agent_core::cursor::StoredCursors::default(),
            out,
            shutdown: tokio_util::sync::CancellationToken::new(),
            start_no: 1,
            registry: std::sync::Arc::default(),
        };
        let config = Arc::new(JournaldConfig::from_section(&section, &host, &agent));
        let run = Run {
            emit: config.emitter("journal", None, &stream_of("journal"), &ctx),
            config,
            units: Units::default(),
            ctx,
            position,
            resumed_at: None,
            oversize_sent: 0,
            oversize_seen: 0,
            audit_lost: None,
        };
        (run, receiver)
    }

    fn sent(
        receiver: &mut tokio::sync::mpsc::Receiver<agent_core::source::Envelope>,
    ) -> Vec<agent_core::source::Envelope> {
        std::iter::from_fn(|| receiver.try_recv().ok()).collect()
    }

    /// Takes in one service's journal, with no rules.
    fn with_unit(run: &mut Run, unit: &str, name: &str) {
        with_rules(run, unit, name, None);
    }

    fn with_rules(run: &mut Run, unit: &str, name: &str, filter: Option<Arc<RecordFilter>>) {
        let units = vec![UnitJournal {
            name: name.into(),
            units: vec![unit.into()],
            dataset: None,
            entries: Entries::Filtered(filter),
        }];
        let runtime = tokio::runtime::Runtime::new().unwrap();
        run.take_units(&units, runtime.handle()).unwrap();
    }

    #[test]
    fn an_entry_of_a_services_unit_goes_out_once_under_the_services_name() {
        let entry = |fields: &str| format!(r#"{{"__CURSOR":"s=a;i=2",{fields}}}"#);
        for (what, line, want) in [
            (
                "its unit",
                entry(r#""_SYSTEMD_UNIT":"nginx.service""#),
                vec!["nginx-journal"],
            ),
            (
                "another unit",
                entry(r#""_SYSTEMD_UNIT":"cron.service""#),
                vec!["journal"],
            ),
            (
                "no unit",
                entry(r#""_TRANSPORT":"kernel""#),
                vec!["journal"],
            ),
            (
                "the loss of its messages, with a gap ahead",
                SUPPRESSED.replace("user@1000.service", "nginx.service"),
                vec!["nginx-journal"; 2],
            ),
            (
                "a notice of that loss a client wrote",
                SUPPRESSED
                    .replace("user@1000.service", "nginx.service")
                    .replace("driver", "journal"),
                vec!["journal"],
            ),
        ] {
            let (mut run, mut receiver) = run(Position::After("s=a;i=1".into()));
            with_unit(&mut run, "nginx.service", "nginx-journal");
            assert_eq!(run.units.matches, ["_SYSTEMD_UNIT=nginx.service"]);
            run.entry(line.as_bytes()).unwrap();
            let sent = sent(&mut receiver);
            let names: Vec<&str> = sent
                .iter()
                .map(|e| &*e.record.as_ref().unwrap().stamp.source.name)
                .collect();
            assert_eq!(names, want, "{what}");
            let streams = sent.iter().all(|e| e.stream == stream_of("journal"));
            assert!(streams, "{what}: one stream has one position");
        }
    }

    #[test]
    fn an_entry_has_one_id_whichever_source_reads_it_for_its_service() {
        let line = r#"{"__CURSOR":"s=a;i=2","_SYSTEMD_UNIT":"nginx.service"}"#;
        let ids = [true, false].map(|is_shared| {
            let (mut run, mut receiver) = run(Position::After("s=a;i=1".into()));
            if is_shared {
                with_unit(&mut run, "nginx.service", "nginx-journal");
            } else {
                let own = stream_of("nginx-journal");
                run.emit = run.config.emitter("nginx-journal", None, &own, &run.ctx);
            }
            run.entry(line.as_bytes()).unwrap();
            sent(&mut receiver)[0].record.as_ref().unwrap().id.clone()
        });
        assert_eq!(ids[0], ids[1]);
    }

    #[test]
    fn oversize_entries_are_counted_from_zero_only_when_other_services_are_read() {
        let (mut run, _receiver) = run(Position::After("s=a;i=1".into()));
        for (unit, before, after) in [("a", 0, 0), ("a", 1, 1), ("b", 1, 0)] {
            run.oversize_sent = before;
            with_unit(&mut run, unit, "web-journal");
            assert_eq!(run.oversize_sent, after, "{unit} {before}");
        }
    }

    #[test]
    fn a_services_rules_act_on_its_gaps_and_its_entries_and_the_position_moves_on() {
        let line = SUPPRESSED.replace("user@1000.service", "nginx.service");
        for (rule, want) in [
            (r#"event.reason == "journal_rate_limited""#, [false, true]),
            (r#"event.MESSAGE.startsWith("Suppressed")"#, [true, false]),
        ] {
            let rules = [agent_core::config::FilterSection::drop(rule)];
            let filter = RecordFilter::new(&rules, false, Arc::new(|| {})).unwrap();
            let (mut run, mut receiver) = run(Position::After("s=a;i=1".into()));
            with_rules(&mut run, "nginx.service", "nginx-journal", filter);
            run.entry(line.as_bytes()).unwrap();
            let sent = sent(&mut receiver);
            let kept: Vec<bool> = sent.iter().map(|e| e.record.is_some()).collect();
            assert_eq!(kept, want, "{rule}");
            assert_eq!(sent[1].cursor, run.position.encode(), "{rule}");
        }
    }

    #[test]
    fn the_entry_the_journal_took_first_is_told_by_its_number_then_by_its_time() {
        for (what, a, b, want) in [
            (
                "one microsecond",
                "s=a;i=9;t=5",
                "s=a;i=a;t=5",
                Ordering::Less,
            ),
            (
                "a clock set back",
                "s=a;i=9;t=5",
                "s=a;i=10;t=4",
                Ordering::Less,
            ),
            (
                "another sequence",
                "s=a;i=9;t=5",
                "s=b;i=1;t=6",
                Ordering::Less,
            ),
            ("no entry", "oldest", "s=a;i=1;t=1", Ordering::Less),
            ("the same", "s=a;i=9;t=5", "s=a;i=9;t=5", Ordering::Equal),
        ] {
            let [a, b] = [a, b].map(|text| Cursor(Bytes::from_static(text.as_bytes())));
            assert_eq!(by_age(&a, &b), want, "{what}");
            assert_eq!(by_age(&b, &a), want.reverse(), "{what}, the other way");
        }
    }

    #[test]
    fn a_services_own_position_is_forgotten_only_after_this_source_went_back_to_it() {
        let (here, web) = ("s=a;i=9;t=9", stream_of("web-journal"));
        for (own, back, gaps) in [
            ("s=a;i=a;t=9", None, 0),
            ("oldest", Some("oldest"), 0),
            ("garbage", Some("oldest"), 1),
        ] {
            let (mut run, mut receiver) = run(Position::After(here.into()));
            let at = Cursor(Bytes::from_static(own.as_bytes()));
            let stored = HashMap::from([(web.clone(), at)]);
            run.ctx.stored = StoredCursors::shared(Arc::new(std::sync::Mutex::new(stored)));
            with_unit(&mut run, "web.service", "web-journal");
            let depths = ["journal", "web-journal"].map(|name| {
                let stats = run.ctx.registry.find(name).unwrap();
                stats.snapshot(name).depth
            });
            assert_eq!(depths, [0, u64::try_from(gaps).unwrap()], "{own}");
            assert_eq!(run.position.text(), back.unwrap_or(here), "{own}");

            let mut sent = sent(&mut receiver);
            let last = sent.pop().unwrap();
            assert!(last.stream == web && last.cursor.is_forget(), "{own}");
            let want = Position::Oldest.encode();
            assert!(sent.iter().all(|e| e.cursor == want), "{own}");
            assert_eq!(sent.is_empty(), back.is_none(), "{own}");
            let named: Vec<&str> = sent
                .iter()
                .filter_map(|e| Some(&*e.record.as_ref()?.stamp.source.name))
                .collect();
            assert_eq!(named, vec!["web-journal"; gaps], "{own}");
        }
    }

    #[test]
    fn a_suppression_sends_a_gap_ahead_of_its_own_entry_at_the_position_before_it() {
        let (mut run, mut receiver) = run(Position::After("s=a;i=1".into()));
        let before = run.position.encode();
        run.entry(SUPPRESSED.as_bytes()).unwrap();
        let envelopes = sent(&mut receiver);
        assert_eq!(envelopes.len(), 2);

        let gap = envelopes[0].record.as_ref().unwrap();
        assert_eq!(
            envelopes[0].cursor, before,
            "a crash replays the entry and its gap"
        );
        assert_eq!(gap.event["gap"], true);
        assert_eq!(gap.event["reason"], "journal_rate_limited");
        assert_eq!(gap.event["unit"], "user@1000.service");
        assert_eq!(gap.event["lost_count"], 133_323);
        assert_eq!(
            gap.event["lost_before_cursor"],
            "s=64ef;i=140d15;b=d571;m=9d5d;t=65e6;x=2d8d"
        );
        assert_eq!(
            gap.event["message"],
            "possible gap in the journal: journald suppressed 133323 messages from user@1000.service"
        );
        assert_eq!(
            gap.time,
            OffsetDateTime::from_unix_timestamp_nanos(1_792_617_235_229_574_000).ok(),
            "stamped when journald dropped them, not when the agent read it"
        );

        let entry = envelopes[1].record.as_ref().unwrap();
        assert_eq!(
            entry.event["MESSAGE_ID"],
            "a596d6fe7bfa4994828e72309e95d61e"
        );
        assert_eq!(
            envelopes[1].cursor.0.as_ref(),
            b"s=64ef;i=140d15;b=d571;m=9d5d;t=65e6;x=2d8d"
        );
        assert_ne!(gap.id, entry.id);
        assert_eq!(gap.tags, tags::sources().journal.into());

        let (mut again, mut replay) = run_again();
        again.entry(SUPPRESSED.as_bytes()).unwrap();
        assert_eq!(
            sent(&mut replay)[0].record.as_ref().unwrap().id,
            gap.id,
            "a replayed gap keeps its id"
        );
    }

    fn run_again() -> (
        Run,
        tokio::sync::mpsc::Receiver<agent_core::source::Envelope>,
    ) {
        run(Position::After("s=a;i=1".into()))
    }

    #[test]
    fn an_audit_total_that_rises_is_a_gap_of_the_difference_and_a_first_total_has_none() {
        let (mut run, mut receiver) = run(Position::Oldest);
        let lines = [
            (
                "b1",
                "audit: audit_lost=1500 audit_rate_limit=0 audit_backlog_limit=8192",
                Some(None),
            ),
            (
                "b1",
                "audit: audit_lost=1800 audit_rate_limit=0 audit_backlog_limit=8192",
                Some(Some(300)),
            ),
            (
                "b1",
                "audit: audit_lost=1800 audit_rate_limit=0 audit_backlog_limit=8192",
                None,
            ),
            (
                "b1",
                "audit: audit_lost=20 audit_rate_limit=0 audit_backlog_limit=8192",
                Some(Some(20)),
            ),
            (
                "b2",
                "audit: audit_lost=7 audit_rate_limit=0 audit_backlog_limit=8192",
                Some(None),
            ),
        ];
        for (boot, message, expected) in lines {
            run.entry(kernel(message, boot).as_bytes()).unwrap();
            let envelopes = sent(&mut receiver);
            let gap = envelopes
                .first()
                .and_then(|e| e.record.as_ref())
                .filter(|r| r.event["gap"] == true);
            match expected {
                None => assert_eq!(envelopes.len(), 1, "{message}: no new loss"),
                Some(count) => {
                    let gap = gap.unwrap_or_else(|| panic!("{message}: a gap"));
                    assert_eq!(gap.event["reason"], "audit_events_lost");
                    assert_eq!(gap.tags, tags::sources().journal_audit.into());
                    assert_eq!(
                        gap.event["lost_count"],
                        count.map_or(Value::Null, Into::into),
                        "{boot} {message}"
                    );
                    assert_eq!(envelopes.len(), 2);
                }
            }
        }
    }

    #[test]
    fn a_cursor_round_trips_and_anything_else_is_reported_by_its_text() {
        for position in [
            Position::Oldest,
            Position::After("s=64ef;i=208d1e;b=8603;m=6896;t=660b;x=4570".into()),
        ] {
            assert_eq!(Position::decode(&position.encode()), Ok(position));
        }
        for bytes in [&b"garbage"[..], b"S=upper", b"\xff\xfe"] {
            let cursor = Cursor(Bytes::copy_from_slice(bytes));
            assert!(Position::decode(&cursor).is_err(), "{bytes:?}");
        }
        assert_eq!(
            Position::decode(&Cursor(Bytes::from_static(b"nope"))),
            Err("nope".to_owned())
        );
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn an_answer_that_never_comes_fails_at_the_limit_and_closes_at_shutdown() {
        for (limit, stops) in [(Duration::from_millis(50), false), (LOOKUP_LIMIT, true)] {
            let shutdown = CancellationToken::new();
            if stops {
                shutdown.cancel();
            }
            let handle = Handle::current();
            let asked = tokio::task::spawn_blocking(move || {
                let mut command = Command::new("sleep");
                answer_within(command.arg("600"), limit, &shutdown, &handle).err()
            });
            let halt = tokio::time::timeout(Duration::from_secs(20), asked).await;
            match halt.expect("it ends").unwrap() {
                Some(Halt::Closed) => assert!(stops),
                Some(Halt::Failed(why)) => {
                    assert!(!stops && why.contains("within 50ms"), "{why}");
                }
                None => panic!("the program answered"),
            }
        }
    }

    #[test]
    fn a_cursor_is_held_only_when_the_first_entry_printed_is_its_own() {
        let first = r#"{"__CURSOR":"s=a;i=1"}"#;
        let other = r#"{"__CURSOR":"s=a;i=9"}"#;
        for (output, held) in [
            (format!("{first}\n{other}\n"), true),
            (format!("{other}\n{first}\n"), false),
            (String::new(), false),
            ("not json\n".to_owned(), false),
        ] {
            assert_eq!(
                first_entry_is(output.as_bytes(), "s=a;i=1"),
                held,
                "{output}"
            );
        }
    }

    #[test]
    fn a_program_that_cannot_run_is_named_at_build() {
        let host = Host {
            id: None,
            name: "h".into(),
            os: "linux".into(),
            via: None,
        };
        let agent = AgentInfo {
            version: "0".into(),
            id: "a".into(),
        };
        let section = JournaldSection {
            name: "journal".into(),
            matches: Vec::new(),
            units: Vec::new(),
            start: StartSection::Now,
            filters: Vec::new(),
            in_place_of: None,
            takes_over: Vec::new(),
            dataset: None,
            unit_journals: None,
        };
        let mut config = JournaldConfig::from_section(&section, &host, &agent);
        config.program = OsString::from("journalctl-not-installed");
        let error = JournaldSource::try_new(config).unwrap_err().to_string();
        assert!(
            error.contains("`journal`") && error.contains("journalctl-not-installed"),
            "{error}"
        );
    }
}
