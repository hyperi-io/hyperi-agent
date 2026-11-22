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
//! `journalctl -o json -f` runs as a child process on a blocking thread, which needs no
//! libsystemd. Its stdout pipe is the only buffer: a stopped sink fills the channel, the thread
//! blocks in `blocking_send`, and `journalctl` blocks on the full pipe. One entry is held at a
//! time, and an entry over [`MAX_ENTRY_BYTES`] is dropped with a gap record.
//!
//! Some loss happens before the agent reads anything, and the journal says so itself: journald's
//! "Suppressed N messages" for a unit over its rate limit, its "Missed N kernel messages", and
//! the kernel's running `audit_lost` count. Each is sent as it is, with a gap record ahead of it
//! saying what was lost.

use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Read};
use std::process::{Child, ChildStderr, ChildStdout, Command, Output, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use agent_core::config::{JournaldSection, StartSection};
use agent_core::cursor::{Cursor, StreamId};
use agent_core::platform::BuildError;
use agent_core::record::{self, AgentInfo, Host, Labels, Record, SourceInfo, derive_id};
use agent_core::source::{Envelope, Source, SourceCtx, SourceError};
use agent_core::source_stats::SourceStats;
use bytes::Bytes;
use serde_json::Value;
use time::OffsetDateTime;
use tokio::runtime::Handle;
use tokio::task::JoinHandle;

/// The longest journal entry, as one line of JSON, that is read. A longer one is dropped and a
/// gap record sent, so no entry holds more memory than this.
pub const MAX_ENTRY_BYTES: usize = 1 << 20;

/// How much of `journalctl`'s stderr is kept for an error message.
const STDERR_KEEP: u64 = 2048;

/// The stored cursor of a stream that reads from the oldest entry.
const OLDEST: &[u8] = b"oldest";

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
            program: OsString::from("journalctl"),
            host: host.clone(),
            agent: agent.clone(),
        }
    }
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
        let stream = StreamId(format!("journald:{}", config.name));
        Ok(Self {
            config: Arc::new(config),
            stream,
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
            stream: self.stream.clone(),
            stats: ctx.registry.source(&self.config.name),
            ctx,
            position: Position::Oldest,
            audit_lost: None,
        };
        let handle = Handle::current();
        tokio::task::spawn_blocking(move || run.run(&handle))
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

/// Why a run stopped before the journal's output ended.
#[derive(Debug)]
enum Halt {
    /// The pipeline closed: not an error, the source stops.
    Closed,
    /// The source needs a restart.
    Failed(String),
}

struct Run {
    config: Arc<JournaldConfig>,
    stream: StreamId,
    /// What the source reports to the heartbeat.
    stats: Arc<SourceStats>,
    ctx: SourceCtx,
    /// After the last entry sent.
    position: Position,
    /// The kernel's `audit_lost` total in the boot last seen, to tell how much more was lost.
    audit_lost: Option<(String, u64)>,
}

impl Run {
    fn run(mut self, handle: &Handle) -> Result<(), SourceError> {
        match self.follow(handle) {
            Ok(()) | Err(Halt::Closed) => Ok(()),
            Err(Halt::Failed(message)) => Err(SourceError {
                source_name: self.config.name.clone(),
                message,
            }),
        }
    }

    fn follow(&mut self, handle: &Handle) -> Result<(), Halt> {
        self.position = self.starting_position()?;

        let mut command = self.journalctl();
        command.args(["-o", "json", "--all", "-f", "-n", "all"]);
        if let Position::After(cursor) = &self.position {
            command.arg(format!("--after-cursor={cursor}"));
        }
        command
            .args(match_arguments(&self.config.matches))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|e| self.cannot_run(&e))?;
        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Halt::Failed("journalctl gave no output pipe".into()));
        };
        let diagnostics = thread::spawn(move || keep_stderr(stderr));
        let child = Arc::new(Mutex::new(child));

        // A thread of its own, not a runtime task: a runtime that is shutting down drops its
        // tasks, and the child must still be killed so the reader below can end.
        let (done, finished) = tokio::sync::oneshot::channel::<()>();
        let watcher = {
            let child = Arc::clone(&child);
            let shutdown = self.ctx.shutdown.clone();
            let handle = handle.clone();
            thread::spawn(move || {
                handle.block_on(async move {
                    tokio::select! {
                        () = shutdown.cancelled() => kill(&child),
                        _ = finished => {}
                    }
                });
            })
        };
        let outcome = self.forward(stdout);
        let _ = done.send(());
        let _ = watcher.join();
        kill(&child);
        let status = child.lock().unwrap_or_else(PoisonError::into_inner).wait();
        let stderr = diagnostics.join().unwrap_or_default();

        outcome?;
        if self.ctx.shutdown.is_cancelled() {
            return Ok(());
        }
        let status = status.map_or_else(
            |e| format!("could not be waited on: {e}"),
            |status| status.to_string(),
        );
        Err(Halt::Failed(format!(
            "journalctl ended with {status}: {stderr}"
        )))
    }

    /// Where reading starts. Fixes the starting point of a stream with no cursor and sends it
    /// as a position marker, and sends a gap record for a cursor the journal no longer holds.
    fn starting_position(&self) -> Result<Position, Halt> {
        let Some(stored) = self.ctx.cursors.get(&self.stream) else {
            let position = match self.config.start {
                StartSection::Now => self
                    .journal_tail()?
                    .map_or(Position::Oldest, Position::After),
                StartSection::Oldest => Position::Oldest,
            };
            self.send(None, &position)?;
            return Ok(position);
        };
        let lost = match Position::decode(stored) {
            Ok(Position::After(cursor)) => {
                if self.holds(&cursor)? {
                    return Ok(Position::After(cursor));
                }
                cursor
            }
            Ok(Position::Oldest) => return Ok(Position::Oldest),
            Err(text) => text,
        };
        let gap = self.gap_record(
            "cursor_missing",
            &format!("possible gap in the journal: the stored cursor {lost} is no longer held"),
            &lost,
            serde_json::json!({ "lost_after_cursor": lost }),
        );
        self.send(Some(gap), &Position::Oldest)?;
        Ok(Position::Oldest)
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
    fn journal_tail(&self) -> Result<Option<String>, Halt> {
        let output = self
            .journalctl()
            .args(["-n", "0", "--show-cursor"])
            .output()
            .map_err(|e| self.cannot_run(&e))?;
        if !output.status.success() {
            return Err(failed(&output));
        }
        Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .find_map(|line| line.strip_prefix("-- cursor: "))
            .map(str::to_owned))
    }

    /// Whether the journal still holds the entry `cursor` names.
    fn holds(&self, cursor: &str) -> Result<bool, Halt> {
        let output = self
            .journalctl()
            .args(["-n", "1", "-o", "json"])
            .arg(format!("--cursor={cursor}"))
            .output()
            .map_err(|e| self.cannot_run(&e))?;
        if output.status.success() {
            return Ok(first_entry_is(&output.stdout, cursor));
        }
        if String::from_utf8_lossy(&output.stderr).contains("cursor") {
            return Ok(false);
        }
        Err(failed(&output))
    }

    /// Sends every entry `stdout` carries, until it closes.
    fn forward(&mut self, stdout: ChildStdout) -> Result<(), Halt> {
        let mut reader = BufReader::with_capacity(64 << 10, stdout);
        let mut line = Vec::new();
        loop {
            match read_capped_line(&mut reader, &mut line, MAX_ENTRY_BYTES) {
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
                self.stats.note_read();
                self.stats.note_dropped();
                self.stats
                    .note_error(&format!("skipping a line journalctl printed: {why}"));
                return Ok(());
            }
        };
        self.stats.note_read();
        let record = self.record(&entry);
        if let Some(gap) = self.upstream_gap(&entry) {
            // Sent at the position before the entry, so a crash between the two replays both and
            // the gap, which keeps its id, is not lost.
            self.send(Some(gap), &self.position)?;
        }
        self.position = Position::After(entry.cursor);
        self.send(Some(record), &self.position)
    }

    /// The gap record for the loss `entry` reports, if it reports one.
    fn upstream_gap(&mut self, entry: &Entry) -> Option<Record> {
        let (reason, message, detail) = match upstream_loss(&entry.event)? {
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
        let mut gap = self.gap_record(reason, &message, &entry.cursor, detail);
        if let Some(fields) = gap.event.as_object_mut() {
            fields.insert("lost_before_cursor".into(), entry.cursor.clone().into());
            fields.retain(|_, value| !value.is_null());
        }
        gap.time = entry.time.or(gap.time);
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

    fn oversize(&self) -> Result<(), Halt> {
        self.stats.note_read();
        self.stats.note_dropped();
        let after = self.position.text();
        let gap = self.gap_record(
            "entry_too_long",
            &format!("a journal entry over {MAX_ENTRY_BYTES} bytes was dropped after {after}"),
            after,
            serde_json::json!({ "lost_after_cursor": after }),
        );
        self.send(Some(gap), &self.position)
    }

    fn record(&self, entry: &Entry) -> Record {
        let host = &self.config.host;
        Record {
            id: derive_id(&[
                record::id_scope(host).as_bytes(),
                self.stream.0.as_bytes(),
                entry.cursor.as_bytes(),
            ]),
            time: entry.time,
            collected: OffsetDateTime::now_utc(),
            host: host.clone(),
            agent: self.config.agent.clone(),
            source: self.source_info(),
            labels: Labels::default(),
            sequence: None,
            event: entry.event.clone(),
        }
    }

    /// A record saying entries may have been lost at the position `lost`, which with the reason
    /// gives it an id, so a replayed gap keeps it. The keys of `detail` join the event's.
    fn gap_record(&self, reason: &str, message: &str, lost: &str, detail: Value) -> Record {
        record::gap_record(
            derive_id(&[
                record::id_scope(&self.config.host).as_bytes(),
                self.stream.0.as_bytes(),
                b"gap",
                reason.as_bytes(),
                lost.as_bytes(),
            ]),
            &self.config.host,
            &self.config.agent,
            self.source_info(),
            message,
            reason,
            detail,
        )
    }

    fn source_info(&self) -> SourceInfo {
        SourceInfo {
            kind: "journald".into(),
            name: self.config.name.clone(),
        }
    }

    fn send(&self, record: Option<Record>, position: &Position) -> Result<(), Halt> {
        let envelope = Envelope {
            stream: self.stream.clone(),
            record,
            cursor: position.encode(),
            start_no: self.ctx.start_no,
        };
        self.stats
            .send_blocking(&self.ctx.out, envelope)
            .map_err(|_| Halt::Closed)
    }
}

fn failed(output: &Output) -> Halt {
    Halt::Failed(format!(
        "journalctl ended with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

fn kill(child: &Mutex<Child>) {
    let _ = child.lock().unwrap_or_else(PoisonError::into_inner).kill();
}

/// The first [`STDERR_KEEP`] bytes of what the child wrote. The rest is read and thrown away,
/// so the child never blocks on a full pipe.
fn keep_stderr(mut stderr: ChildStderr) -> String {
    let mut kept = Vec::new();
    let _ = (&mut stderr).take(STDERR_KEEP).read_to_end(&mut kept);
    let _ = io::copy(&mut stderr, &mut io::sink());
    String::from_utf8_lossy(&kept).trim().to_owned()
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
    let Value::Object(fields) =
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
    let event = Value::Object(
        fields
            .into_iter()
            .map(|(name, value)| (name, readable(value)))
            .collect(),
    );
    Ok(Entry {
        cursor,
        time,
        event,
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
            Value::String(String::from_utf8_lossy(&bytes).into_owned())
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

/// What one read of a line found.
#[derive(Debug, PartialEq, Eq)]
enum Line {
    /// A whole line is in the buffer.
    Complete,
    /// The line was over the cap: it was read and thrown away.
    TooLong,
    /// The stream ended. A last line with no newline was cut off, so it is not returned.
    End,
}

/// Reads one line into `out`, keeping at most `cap` bytes of it. A longer line is read to its
/// newline and discarded, so memory stays bounded and the next line starts clean.
fn read_capped_line<R: BufRead>(reader: &mut R, out: &mut Vec<u8>, cap: usize) -> io::Result<Line> {
    out.clear();
    let mut too_long = false;
    loop {
        let buffer = match reader.fill_buf() {
            Ok(buffer) => buffer,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if buffer.is_empty() {
            return Ok(Line::End);
        }
        let newline = buffer.iter().position(|&b| b == b'\n');
        let chunk = &buffer[..newline.unwrap_or(buffer.len())];
        if !too_long {
            if out.len() + chunk.len() > cap {
                too_long = true;
                out.clear();
            } else {
                out.extend_from_slice(chunk);
            }
        }
        let used = chunk.len() + usize::from(newline.is_some());
        reader.consume(used);
        if newline.is_some() {
            return Ok(if too_long {
                Line::TooLong
            } else {
                Line::Complete
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor as IoCursor;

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
        };
        let (out, receiver) = tokio::sync::mpsc::channel(16);
        let run = Run {
            config: Arc::new(JournaldConfig::from_section(&section, &host, &agent)),
            stream: StreamId("journald:journal".into()),
            stats: Arc::default(),
            ctx: SourceCtx {
                cursors: agent_core::cursor::Cursors::new(),
                out,
                shutdown: tokio_util::sync::CancellationToken::new(),
                start_no: 1,
                registry: std::sync::Arc::default(),
            },
            position,
            audit_lost: None,
        };
        (run, receiver)
    }

    fn sent(
        receiver: &mut tokio::sync::mpsc::Receiver<agent_core::source::Envelope>,
    ) -> Vec<agent_core::source::Envelope> {
        std::iter::from_fn(|| receiver.try_recv().ok()).collect()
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
    fn a_line_over_the_cap_is_discarded_whole_and_the_next_is_read_clean() {
        let mut input = IoCursor::new(b"short\nthis one is far too long\nafter\ncut off".to_vec());
        let mut out = Vec::new();
        let mut read = |cap| read_capped_line(&mut input, &mut out, cap).unwrap();
        assert_eq!(read(10), Line::Complete);
        assert_eq!(read(10), Line::TooLong);
        assert_eq!(read(10), Line::Complete);
        assert_eq!(
            read(10),
            Line::End,
            "a last line with no newline is cut off"
        );
    }

    #[test]
    fn a_line_exactly_at_the_cap_is_kept_and_one_past_it_is_not() {
        let mut out = Vec::new();
        let mut at_cap = IoCursor::new(b"12345\n".to_vec());
        assert_eq!(
            read_capped_line(&mut at_cap, &mut out, 5).unwrap(),
            Line::Complete
        );
        assert_eq!(out, b"12345");
        let mut past_cap = IoCursor::new(b"123456\n".to_vec());
        assert_eq!(
            read_capped_line(&mut past_cap, &mut out, 5).unwrap(),
            Line::TooLong
        );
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
