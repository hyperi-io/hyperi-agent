// Project:   hyperi-agent
// File:      crates/agent-macos/src/audit_spool.rs
// Purpose:   Source that reads one stream of the macOS endpoint integration's spool
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Source that reads one stream of the macOS endpoint integration's spool.
//!
//! The integration appends NDJSON to segments in `spool/<stream>`, named
//! `seg.<unix minute>.<part>.ndjson`. A name never sorts below one written before it: after the
//! clock steps back, the writer keeps the last minute and opens the next part. A segment is
//! finished once a later one exists or its minute has passed. The source reads finished segments
//! in name order, the order the integration's forwarder sorts them in. It skips `.last`, and
//! `raw.fifo`, where a second reader would take records from the integration's tagger.
//!
//! The stream's cursor is a position in the spool: the segment being read, the bytes read of it,
//! and the newest segment read to its end. Once the pipeline has stored that last one and a later
//! segment exists, it goes in the integration's cursor file for the agent, so the forwarder deletes
//! only segments the agent has kept. The newest segment waits, because after a clock step back
//! the writer appends to it, and those lines are read from the offset. A segment deleted before
//! the agent read it, as the integration's spool cap does when the agent falls behind, is a gap
//! record.
//!
//! The cap deletes while the agent is stopped too. `spool/<stream>/.dropped` counts
//! those records: its first line has an empty segment and the total since the file began, and the
//! rest name the last segments. The cursor keeps the total, and a rise is a gap record.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agent_core::config::{HyperiAuditSection, HyperiAuditStream};
use agent_core::cursor::{Cursor, StreamId, replace_private_file};
use agent_core::lines::{Line, read_capped_line};
use agent_core::record::{AgentInfo, Host, Interned, Record};
use agent_core::source::{Emitter, Halt, Source, SourceCtx, SourceError};
use agent_core::tags::{self, Dataset};
use bytes::Bytes;
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::runtime::Handle;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::{Skipped, is_own};

#[doc(hidden)]
pub mod fuzz;

/// The macOS endpoint integration's state folder: root's alone, so only a root agent reads it.
pub const STATE_DIR: &str = "/var/db/hyperi-audit";

/// The file its installer writes in [`STATE_DIR`].
pub const INSTALLED: &str = "installed.sha";

/// The longest spool line read. A longer one is dropped with a gap record.
pub const MAX_LINE_BYTES: usize = 1 << 20;

/// The most of the integration's config file read.
const MAX_SETTINGS_BYTES: u64 = 4 << 20;

/// How often the spool is listed and the cursor file brought up to date.
const POLL: Duration = Duration::from_secs(2);

/// The name the integration's forwarder waits on with `forward=false`, in its cursor file names.
const OUTPUT: &str = "hyperi-agent";

/// Where the integration's `config_get` reads a setting: managed preferences, then its config
/// file of `KEY=value` lines.
const SETTINGS: [&str; 2] = [
    "/Library/Managed Preferences/io.hyperi.audit.plist",
    "/Library/Application Support/HyperI/audit/config",
];

/// The most read of the integration's `.dropped`, which has at most 1,000 lines.
const MAX_DROPS_BYTES: u64 = 1 << 20;

/// The cursor layout, first in every cursor so a later layout can be told apart.
const FORMAT: &str = "1";

/// Seconds since the Unix epoch.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// One spool source's settings.
pub struct SpoolConfig {
    /// The configured source name.
    pub name: String,
    /// The stream read.
    pub stream: HyperiAuditStream,
    /// The integration's state folder, which holds `spool` and `cursor`.
    pub dir: PathBuf,
    /// The integration's settings: its managed preferences, then its config file.
    pub settings: [PathBuf; 2],
    /// How often the spool is listed.
    pub poll: Duration,
    /// The clock the integration names segments by.
    pub clock: Clock,
    /// Stamped on every record.
    pub host: Host,
    /// Stamped on every record.
    pub agent: AgentInfo,
}

impl SpoolConfig {
    /// The settings for `section`, reading the integration's own state folder.
    #[must_use]
    pub fn from_section(section: &HyperiAuditSection, host: &Host, agent: &AgentInfo) -> Self {
        Self {
            name: section.name.clone(),
            stream: section.stream,
            dir: PathBuf::from(STATE_DIR),
            settings: SETTINGS.map(PathBuf::from),
            poll: POLL,
            clock: Arc::new(|| OffsetDateTime::now_utc().unix_timestamp()),
            host: host.clone(),
            agent: agent.clone(),
        }
    }
}

/// Reads one stream of the macOS endpoint integration's spool.
pub struct HyperiAuditSource {
    config: Arc<SpoolConfig>,
    stream: StreamId,
}

impl HyperiAuditSource {
    /// A source for `config`.
    #[must_use]
    pub fn new(config: SpoolConfig) -> Self {
        let stream = StreamId(format!(
            "hyperi_audit:{}:{}",
            config.stream.as_str(),
            config.name
        ));
        Self {
            config: Arc::new(config),
            stream,
        }
    }
}

impl Source for HyperiAuditSource {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn owns(&self, stream: &StreamId) -> bool {
        *stream == self.stream
    }

    fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
        let run = Run::new(Arc::clone(&self.config), self.stream.clone(), ctx);
        let handle = Handle::current();
        tokio::task::spawn_blocking(move || run.run(&handle))
    }
}

/// The minute a segment name such as `seg.0029531234.0000.ndjson` belongs to, or none for a name
/// that is not a segment.
fn minute_of(name: &str) -> Option<i64> {
    let (minute, part) = name
        .strip_prefix("seg.")?
        .strip_suffix(".ndjson")?
        .split_once('.')?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(minute) || !digits(part) {
        return None;
    }
    minute.parse().ok()
}

/// Where reading resumes, and how far the spool has been read whole.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Position {
    /// The segment being read, or empty before the first.
    segment: String,
    /// Bytes of `segment` read.
    offset: u64,
    /// The newest segment read to its end once it was finished.
    done: Option<String>,
    /// The total in the integration's `.dropped` that has been reported.
    dropped: u64,
}

impl Position {
    /// Before the oldest segment, with `dropped` records lost before the stream was first read.
    const fn oldest(dropped: u64) -> Self {
        Self {
            segment: String::new(),
            offset: 0,
            done: None,
            dropped,
        }
    }

    fn encode(&self) -> Cursor {
        let name = |s: &str| if s.is_empty() { "-" } else { s }.to_owned();
        Cursor(Bytes::from(format!(
            "{FORMAT} {} {} {} {}",
            name(&self.segment),
            self.offset,
            name(self.done.as_deref().unwrap_or_default()),
            self.dropped,
        )))
    }

    /// The position a stored cursor holds, or none when it holds none.
    fn decode(cursor: &Cursor) -> Option<Self> {
        let text = std::str::from_utf8(&cursor.0).ok()?;
        let parts: Vec<&str> = text.split(' ').collect();
        let [FORMAT, segment, offset, done, dropped] = parts.as_slice() else {
            return None;
        };
        let name = |s: &str| match s {
            "-" => Some(None),
            s if minute_of(s).is_some() => Some(Some(s.to_owned())),
            _ => None,
        };
        Some(Self {
            segment: name(segment)?.unwrap_or_default(),
            offset: offset.parse().ok()?,
            done: name(done)?,
            dropped: dropped.parse().ok()?,
        })
    }
}

/// One segment the integration's spool cap deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Drop {
    segment: String,
    records: u64,
}

/// What the integration's `.dropped` says.
#[derive(Debug, Default, PartialEq, Eq)]
struct Drops {
    /// Records deleted since the file began.
    total: u64,
    /// The last segments deleted, oldest first.
    named: Vec<Drop>,
}

impl Drops {
    /// The counts in the file at `path`, or none counted when there is no file.
    fn read(path: &Path) -> io::Result<Self> {
        let invalid = |why| io::Error::new(io::ErrorKind::InvalidData, why);
        match fs::symlink_metadata(path) {
            Ok(found) if !found.is_file() => return Err(invalid("not a regular file")),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e),
        }
        let text = read_capped(path, MAX_DROPS_BYTES)?;
        Self::parse(&text).ok_or_else(|| invalid("not its format"))
    }

    /// A line after the first that doesn't read, such as one still being written, is left out.
    fn parse(text: &str) -> Option<Self> {
        let entry = |line: &str| {
            let entry: Value = serde_json::from_str(line).ok()?;
            Some(Drop {
                segment: entry["segment"].as_str()?.to_owned(),
                records: entry["records"].as_u64()?,
            })
        };
        let mut lines = text.lines();
        let Some(first) = lines.next() else {
            return Some(Self::default());
        };
        let total = entry(first).filter(|first| first.segment.is_empty())?;
        Some(Self {
            total: total.records,
            named: lines.filter_map(entry).collect(),
        })
    }

    /// The segments behind the last `records` counted, as far back as the file names them.
    fn last(&self, records: u64) -> &[Drop] {
        let mut left = records;
        let from = self.named.iter().rposition(|d| {
            let done = left == 0;
            left = left.saturating_sub(d.records);
            done
        });
        &self.named[from.map_or(0, |at| at + 1)..]
    }
}

/// What failed at the last look, so each failure is reported once.
#[derive(Default)]
struct Failing {
    folder: bool,
    cursor_file: bool,
    drops: bool,
}

struct Run {
    config: Arc<SpoolConfig>,
    emit: Emitter,
    ctx: SourceCtx,
    position: Position,
    /// Segments listed and not yet read to their end, so one deleted unread is reported.
    unread: BTreeSet<String>,
    failing: Failing,
    /// Whether the total at the stream's first read is still to be found, as `.dropped` didn't
    /// read then.
    before_unknown: bool,
    /// The listed segments already counted as lost: each is named before it is deleted.
    counted: BTreeSet<String>,
    /// The newest segment at the last look, which the cursor file never names.
    newest: Option<String>,
    skipped: Skipped,
}

/// The dataset of `stream`, the same as where the agent reads those records itself.
fn dataset_of(stream: HyperiAuditStream) -> Interned<Dataset> {
    match stream {
        HyperiAuditStream::Audit | HyperiAuditStream::Files => tags::sources().macos_audit,
        HyperiAuditStream::Syslog => tags::sources().macos_log,
    }
}

impl Run {
    fn new(config: Arc<SpoolConfig>, stream: StreamId, ctx: SourceCtx) -> Self {
        Self {
            emit: Emitter::new(
                "hyperi_audit",
                &config.name,
                stream,
                dataset_of(config.stream),
                (&config.host, &config.agent),
                &ctx,
            ),
            config,
            ctx,
            position: Position::oldest(0),
            unread: BTreeSet::new(),
            failing: Failing::default(),
            before_unknown: false,
            counted: BTreeSet::new(),
            newest: None,
            skipped: Skipped::default(),
        }
    }

    fn run(mut self, handle: &Handle) -> Result<(), SourceError> {
        let ran = self.follow(handle);
        Halt::end(ran, &self.config.name)
    }

    fn follow(&mut self, handle: &Handle) -> Result<(), Halt> {
        if integration_forwards(&self.config.settings) {
            let text = "the macOS endpoint integration has no `forward=false`, so it sends the \
                        same records and deletes segments the agent has not read";
            tracing::warn!(source = %self.config.name, "{text}");
            self.emit.stats.note_error(text);
        }
        self.start()?;
        loop {
            self.poll()?;
            self.sync_cursor_file();
            if !pause(handle, &self.ctx.shutdown, self.config.poll) {
                return Ok(());
            }
        }
    }

    /// Takes the starting position, and notes its segment as unread when it was part read, so a
    /// deletion while the agent was stopped is reported.
    fn start(&mut self) -> Result<(), Halt> {
        self.position = self.starting_position()?;
        if minute_of(&self.position.segment).is_some()
            && self.position.done.as_ref() != Some(&self.position.segment)
        {
            self.unread.insert(self.position.segment.clone());
        }
        Ok(())
    }

    /// Fixes the starting point of a stream with no cursor and sends it as a position marker,
    /// and sends a gap record for a stored cursor that holds no position.
    fn starting_position(&mut self) -> Result<Position, Halt> {
        // Records lost before the stream was first read are no gap in it.
        let before = self.drops().map(|drops| drops.total);
        let stored = self.ctx.cursors.get(&self.emit.stream);
        let read_before = stored.is_some_and(|stored| Position::decode(stored).is_some());
        self.before_unknown = before.is_none() && !read_before;
        let before = before.unwrap_or_default();
        let Some(stored) = stored else {
            let position = Position::oldest(before);
            self.send(None, &position)?;
            return Ok(position);
        };
        if let Some(position) = Position::decode(stored) {
            return Ok(position);
        }
        let text = String::from_utf8_lossy(&stored.0).into_owned();
        let gap = self.emit.gap(
            "cursor_unreadable",
            &format!(
                "possible gap in the spool: the stored cursor {text} holds no spool position, so \
                 the spool is read again from its oldest segment"
            ),
            &text,
            serde_json::json!({ "lost_after_cursor": text }),
        );
        let position = Position::oldest(before);
        self.send(Some(gap), &position)?;
        Ok(position)
    }

    fn spool_dir(&self) -> PathBuf {
        self.config
            .dir
            .join("spool")
            .join(self.config.stream.as_str())
    }

    fn now_minute(&self) -> i64 {
        (self.config.clock)().div_euclid(60)
    }

    /// Reads every finished segment past the position, oldest first.
    fn poll(&mut self) -> Result<(), Halt> {
        let now = self.now_minute();
        let dir = self.spool_dir();
        let listed = match list_segments(&dir) {
            Ok(listed) => {
                self.failing.folder = false;
                listed
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !self.failing.folder {
                    self.failing.folder = true;
                    let text = format!("{} is missing: nothing to read yet", dir.display());
                    tracing::warn!(source = %self.config.name, "{text}");
                    // An integration older than this stream never makes its folder.
                    if self.config.stream != HyperiAuditStream::Files {
                        self.emit.stats.note_error(&text);
                    }
                }
                return Ok(());
            }
            Err(e) => {
                return Err(Halt::Failed(format!("cannot list {}: {e}", dir.display())));
            }
        };
        // After the listing: the integration names a segment before it deletes it.
        self.report_dropped()?;
        self.report_deleted(&listed)?;
        self.counted.retain(|name| listed.contains(name));
        for name in &listed {
            let unread = *name > self.position.segment
                || (*name == self.position.segment && self.position.done.as_ref() != Some(name));
            if unread && !self.counted.contains(name) {
                self.unread.insert(name.clone());
            }
        }
        let newest = listed.last().cloned();
        self.newest.clone_from(&newest);
        for name in listed.range(self.position.segment.clone()..) {
            let Some(minute) = minute_of(name) else {
                continue;
            };
            // The writer closes a segment before it opens the next.
            let closed = newest.as_ref() != Some(name);
            if !(closed || minute < now)
                || !self.read_segment(&dir, name, closed || minute < now - 1)?
            {
                break;
            }
        }
        Ok(())
    }

    /// What the integration's `.dropped` says, or none when it can't be read.
    fn drops(&mut self) -> Option<Drops> {
        let path = self.spool_dir().join(".dropped");
        match Drops::read(&path) {
            Ok(drops) => {
                self.failing.drops = false;
                Some(drops)
            }
            Err(e) => {
                if !self.failing.drops {
                    let text = format!("cannot read {}: {e}", path.display());
                    tracing::warn!(source = %self.config.name, "{text}");
                    self.emit.stats.note_error(&text);
                }
                self.failing.drops = true;
                None
            }
        }
    }

    /// Sends a gap record for what the integration's spool cap has deleted since the last look.
    fn report_dropped(&mut self) -> Result<(), Halt> {
        let before = self.position.dropped;
        // Nothing is counted in a file that is missing or being made again.
        let changed = |drops: &Drops| drops.total != 0 && drops.total != before;
        let Some(drops) = self.drops() else {
            return Ok(());
        };
        let first_read = std::mem::take(&mut self.before_unknown);
        if !changed(&drops) {
            return Ok(());
        }
        self.position.dropped = drops.total;
        if first_read {
            return self.send(None, &self.position);
        }
        // A lower total is a new file.
        let counted = drops.total.checked_sub(before).unwrap_or(drops.total);
        let recent = drops.last(counted);
        // The cursor file lags behind, so the integration counts segments read whole since. They
        // are the oldest, and those the file no longer names are older still.
        let sum = |drops: &[Drop]| {
            drops
                .iter()
                .fold(0_u64, |sum, d| sum.saturating_add(d.records))
        };
        let read = |d: &Drop| self.position.done.as_ref() >= Some(&d.segment);
        let unread = &recent[recent.partition_point(read)..];
        let all_named = unread.len() < recent.len() || sum(recent) >= counted;
        let lost = if all_named { sum(unread) } else { counted };
        let first = unread.first().filter(|_| all_named).map(|d| &d.segment);
        let end = unread.last().map(|d| &d.segment);
        for gone in recent {
            self.unread.remove(&gone.segment);
            self.counted.insert(gone.segment.clone());
        }
        if lost == 0 {
            return self.send(None, &self.position);
        }
        let gap = self.emit.gap(
            "spool_records_dropped",
            &format!(
                "possible gap in the spool: the integration's spool cap deleted up to {lost} \
                 records the agent had not read, as it does when the agent is stopped or falls \
                 behind"
            ),
            &format!("dropped:{before}:{}", drops.total),
            serde_json::json!({
                "lost_records": lost,
                "first_segment": first,
                "last_segment": end,
                "dropped_before": before,
                "dropped_total": drops.total,
            }),
        );
        self.send(Some(gap), &self.position)
    }

    /// Sends a gap record for each segment listed earlier and gone before it was read whole.
    fn report_deleted(&mut self, listed: &BTreeSet<String>) -> Result<(), Halt> {
        let gone: Vec<String> = self.unread.difference(listed).cloned().collect();
        for name in gone {
            self.report_gone(&name)?;
        }
        Ok(())
    }

    /// Sends a gap record for segment `name`, unless it was read whole.
    fn report_gone(&mut self, name: &str) -> Result<(), Halt> {
        if !self.unread.remove(name) {
            return Ok(());
        }
        let read = if name == self.position.segment {
            self.position.offset
        } else {
            0
        };
        let gap = self.emit.gap(
            "spool_segment_deleted",
            &format!(
                "possible gap in the spool: segment {name} was deleted after {read} bytes were \
                 read, as the integration's spool cap does when the agent falls behind, and its \
                 forwarder does without `forward=false`"
            ),
            name,
            serde_json::json!({ "segment": name, "lost_after_offset": read }),
        );
        self.send(Some(gap), &self.position)
    }

    /// Sends the lines of finished segment `name` past the position. True once it is read to its
    /// end. A last line with no newline waits for its writer, unless the segment is `settled`,
    /// when it is dropped with a gap record.
    fn read_segment(&mut self, dir: &Path, name: &str, settled: bool) -> Result<bool, Halt> {
        if self.position.segment != name {
            name.clone_into(&mut self.position.segment);
            self.position.offset = 0;
        }
        let path = dir.join(name);
        let file = match File::open(&path) {
            Ok(file) => file,
            // Deleted since it was listed. It is reported from this position, and those after it
            // are read at once, as the spool's cap can delete them next.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Before a later segment is read whole, which counts this one as read.
                self.report_dropped()?;
                self.report_gone(name)?;
                return Ok(true);
            }
            Err(e) => return Err(Halt::Failed(format!("cannot open {}: {e}", path.display()))),
        };
        let failed = |e: io::Error| Halt::Failed(format!("reading {}: {e}", path.display()));
        let length = file.metadata().map_err(failed)?.len();
        let mut reader = BufReader::with_capacity(64 << 10, file);
        reader
            .seek(SeekFrom::Start(self.position.offset))
            .map_err(failed)?;
        let mut line = Vec::new();
        loop {
            // A restarted source's old thread stops here, not at the end of a backlog.
            if self.ctx.shutdown.is_cancelled() {
                return Err(Halt::Closed);
            }
            let at = self.position.offset;
            let read = read_capped_line(&mut reader, &mut line, MAX_LINE_BYTES).map_err(failed)?;
            if read == Line::End {
                break;
            }
            self.position.offset = reader.stream_position().map_err(failed)?;
            if read == Line::Complete {
                self.line(name, at, &line)?;
            } else {
                self.oversize(name, at)?;
            }
        }
        let tail = length.saturating_sub(self.position.offset);
        if tail > 0 {
            if !settled {
                return Ok(false);
            }
            self.emit.stats.note_read();
            self.emit.stats.note_dropped();
            let at = self.position.offset;
            self.position.offset = length;
            let gap = self.emit.gap(
                "segment_cut_off",
                &format!(
                    "a spool line was dropped: segment {name} ends {tail} bytes into a line, after \
                     byte {at}"
                ),
                &format!("{name}:{at}"),
                serde_json::json!({ "segment": name, "lost_after_offset": at }),
            );
            self.send(Some(gap), &self.position)?;
        }
        if self.position.done.as_deref() != Some(name) {
            self.position.done = Some(name.to_owned());
            self.unread.remove(name);
            self.send(None, &self.position)?;
        }
        Ok(true)
    }

    fn line(&self, segment: &str, at: u64, line: &[u8]) -> Result<(), Halt> {
        self.emit.stats.note_read();
        let event = match parse_line(line) {
            Ok(event) => event,
            Err(why) => {
                let text = format!("skipping line at byte {at} of {segment}: {why}");
                self.skipped.warn(&self.config.name, &text);
                self.emit.stats.note_dropped();
                self.emit.stats.note_error(&text);
                return Ok(());
            }
        };
        if is_own(&event) {
            self.emit.stats.note_dropped();
            return Ok(());
        }
        let record = self.record(segment, at, event);
        self.send(Some(record), &self.position)
    }

    fn oversize(&self, segment: &str, at: u64) -> Result<(), Halt> {
        self.emit.stats.note_read();
        self.emit.stats.note_dropped();
        let gap = self.emit.gap(
            "line_too_long",
            &format!(
                "a spool line over {MAX_LINE_BYTES} bytes was dropped at byte {at} of {segment}"
            ),
            &format!("{segment}:{at}"),
            serde_json::json!({ "segment": segment, "lost_after_offset": at }),
        );
        self.send(Some(gap), &self.position)
    }

    fn record(&self, segment: &str, at: u64, event: Value) -> Record {
        let time = event
            .get("time")
            .and_then(Value::as_str)
            .and_then(|t| OffsetDateTime::parse(t, &Rfc3339).ok());
        let id = self
            .emit
            .id(&[segment.as_bytes(), at.to_string().as_bytes()]);
        self.emit.record(id, time, event)
    }

    fn send(&self, record: Option<Record>, position: &Position) -> Result<(), Halt> {
        self.emit.send(record, position.encode())
    }

    /// Writes the newest segment the pipeline has stored as read whole to the integration's
    /// cursor file, once a later segment exists and every line of it is stored.
    fn sync_cursor_file(&mut self) {
        let Some(stored) = self
            .ctx
            .stored
            .get(&self.emit.stream)
            .and_then(|cursor| Position::decode(&cursor))
        else {
            return;
        };
        let Some(done) = stored.done else {
            return;
        };
        if self.newest.as_ref() <= Some(&done) {
            return;
        }
        // Lines a clock step appended after it was read whole wait until they are stored too.
        if stored.segment == done {
            match fs::metadata(self.spool_dir().join(&done)) {
                Ok(meta) if meta.len() > stored.offset => return,
                // The integration deletes what it's told is done, so a size not known waits too.
                Err(e) if e.kind() != io::ErrorKind::NotFound => return,
                _ => {}
            }
        }
        let dir = self.config.dir.join("cursor");
        let name = format!("{OUTPUT}.{}", self.config.stream.as_str());
        let file = dir.join(&name);
        if read_capped(&file, 256).is_ok_and(|text| text.trim_end() == done) {
            return;
        }
        match replace_private_file(&dir, &name, format!("{done}\n").as_bytes()) {
            Ok(()) => self.failing.cursor_file = false,
            Err(e) => {
                if !self.failing.cursor_file {
                    let text = format!("cannot write {}: {e}", file.display());
                    tracing::warn!(source = %self.config.name, "{text}");
                    self.emit.stats.note_error(&text);
                }
                self.failing.cursor_file = true;
            }
        }
    }
}

/// Whether the integration sends its own records: its `forward`, read as its `config_get` reads
/// it from `[managed, config]`, where only `false` turns it off.
fn integration_forwards([managed, config]: &[PathBuf; 2]) -> bool {
    let from_managed = || {
        let out = std::process::Command::new("/usr/bin/plutil")
            .env_clear()
            .args(["-extract", "forward", "raw", "-o", "-"])
            .arg(managed)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()
            .filter(|out| out.status.success())?;
        Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    };
    let from_config = || {
        BufReader::new(File::open(config).ok()?.take(MAX_SETTINGS_BYTES))
            .split(b'\n')
            .map_while(Result::ok)
            .find_map(|line| {
                let forward = line.strip_prefix(b"forward=")?;
                Some(String::from_utf8_lossy(forward).trim_end().to_owned())
            })
    };
    let value = managed
        .is_file()
        .then(from_managed)
        .flatten()
        .filter(|v| !v.is_empty())
        .or_else(from_config);
    value.as_deref() != Some("false")
}

/// The first `limit` bytes of a text file.
fn read_capped(path: &Path, limit: u64) -> io::Result<String> {
    let mut text = String::new();
    File::open(path)?.take(limit).read_to_string(&mut text)?;
    Ok(text)
}

/// Waits `wait`, or less when `shutdown` comes first. False on shutdown.
fn pause(handle: &Handle, shutdown: &CancellationToken, wait: Duration) -> bool {
    handle.block_on(async {
        tokio::select! {
            () = shutdown.cancelled() => false,
            () = tokio::time::sleep(wait) => true,
        }
    })
}

/// The segment names in `dir`, in name order.
fn list_segments(dir: &Path) -> io::Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        // Not a symlink, FIFO or folder, which the writer never makes.
        if !entry.file_type()?.is_file() {
            continue;
        }
        let file_name = entry.file_name();
        if let Some(name) = file_name.to_str()
            && minute_of(name).is_some()
        {
            names.insert(name.to_owned());
        }
    }
    Ok(names)
}

/// The event on one spool line, which must be a JSON object. A byte order mark is passed over,
/// and an invalid UTF-8 byte is read as U+FFFD.
fn parse_line(line: &[u8]) -> Result<Value, String> {
    let line = line.trim_prefix(b"\xEF\xBB\xBF");
    let parsed = serde_json::from_slice(line).or_else(|e| match std::str::from_utf8(line) {
        Ok(_) => Err(e),
        Err(_) => serde_json::from_str(&String::from_utf8_lossy(line)),
    });
    match parsed {
        Ok(event @ Value::Object(_)) => Ok(event),
        Ok(_) => Err("not a JSON object".into()),
        Err(e) => Err(format!("not JSON: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicI64, Ordering};

    use agent_core::cursor::{Cursors, StoredCursors};
    use agent_core::source::Envelope;
    use tokio::sync::mpsc;

    use super::*;

    /// A finished minute, with `NOW` two minutes on.
    const MINUTE: i64 = 29_531_234;
    const NOW: i64 = (MINUTE + 2) * 60 + 5;

    fn seg(minute: i64, part: u32) -> String {
        format!("seg.{minute:010}.{part:04}.ndjson")
    }

    fn stream() -> StreamId {
        StreamId("hyperi_audit:audit:audit".into())
    }

    struct Harness {
        dir: tempfile::TempDir,
        clock: Arc<AtomicI64>,
        stored: Arc<Mutex<Cursors>>,
    }

    impl Harness {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let spool = dir.path().join("spool/audit");
            fs::create_dir_all(&spool).unwrap();
            // The writer's note of the last name it used, which is not a segment.
            fs::write(spool.join(".last"), format!("{}\n", seg(MINUTE + 9, 0))).unwrap();
            Self {
                dir,
                clock: Arc::new(AtomicI64::new(NOW)),
                stored: Arc::default(),
            }
        }

        fn write(&self, name: &str, text: &str) {
            use std::io::Write as _;
            let mut file = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.dir.path().join("spool/audit").join(name))
                .unwrap();
            file.write_all(text.as_bytes()).unwrap();
        }

        fn run(&self, cursors: Cursors) -> (Run, mpsc::Receiver<Envelope>) {
            let clock = Arc::clone(&self.clock);
            let config = SpoolConfig {
                name: "audit".into(),
                stream: HyperiAuditStream::Audit,
                dir: self.dir.path().to_owned(),
                settings: [
                    self.dir.path().join("managed.plist"),
                    self.dir.path().join("config"),
                ],
                poll: Duration::from_millis(10),
                clock: Arc::new(move || clock.load(Ordering::Relaxed)),
                host: Host {
                    id: None,
                    name: "h".into(),
                    os: "macos".into(),
                    via: None,
                },
                agent: AgentInfo {
                    version: "0".into(),
                    id: "a".into(),
                },
            };
            let (out, receiver) = mpsc::channel(1024);
            let ctx = SourceCtx {
                cursors,
                stored: StoredCursors::shared(Arc::clone(&self.stored)),
                out,
                shutdown: CancellationToken::new(),
                start_no: 1,
                registry: Arc::default(),
            };
            let mut run = Run::new(Arc::new(config), stream(), ctx);
            run.start().unwrap();
            (run, receiver)
        }

        /// Stores `cursor` as the pipeline does once its batch is kept.
        fn store(&self, cursor: &Cursor) {
            self.stored.lock().unwrap().insert(stream(), cursor.clone());
        }

        fn cursor_file(&self) -> Option<String> {
            fs::read_to_string(self.dir.path().join("cursor/hyperi-agent.audit")).ok()
        }
    }

    fn sent(receiver: &mut mpsc::Receiver<Envelope>) -> Vec<Envelope> {
        std::iter::from_fn(|| receiver.try_recv().ok()).collect()
    }

    /// Each record's `key` and each gap's `reason`, in order, leaving out position markers.
    fn keys(envelopes: &[Envelope]) -> Vec<String> {
        envelopes
            .iter()
            .filter_map(|e| e.record.as_ref())
            .map(|r| {
                let field = if r.event["gap"] == true {
                    "reason"
                } else {
                    "key"
                };
                r.event[field].as_str().unwrap_or_default().to_owned()
            })
            .collect()
    }

    fn line(key: &str) -> String {
        format!("{{\"time\":\"2026-11-20T02:33:08.811699Z\",\"host\":\"mac\",\"key\":\"{key}\"}}\n")
    }

    #[test]
    fn segment_names_give_their_minute_and_anything_else_is_not_a_segment() {
        for (name, minute) in [
            ("seg.0029531234.0000.ndjson", Some(MINUTE)),
            ("seg.0029531234.10000.ndjson", Some(MINUTE)),
            ("seg.0029531234.0000.ndjson.tmp", None),
            ("seg.002953123x.0000.ndjson", None),
            ("seg..0000.ndjson", None),
            ("seg.0029531234.ndjson", None),
            ("raw.fifo", None),
        ] {
            assert_eq!(minute_of(name), minute, "{name}");
        }
    }

    #[test]
    fn a_position_round_trips_and_anything_else_is_no_position() {
        for position in [
            Position::oldest(0),
            Position::oldest(12),
            Position {
                segment: seg(MINUTE, 1),
                offset: 4096,
                done: Some(seg(MINUTE, 0)),
                dropped: 7,
            },
        ] {
            assert_eq!(Position::decode(&position.encode()), Some(position));
        }
        for text in [
            "",
            "2 - 0 - 0",
            "1 - 0 -",
            "1 0 - 0 0",
            "1 - 0 - x",
            "1 - 0 - 7 7",
            "1 .last 0 - 0",
            "1 raw.fifo 0 - 0",
            "1 - -1 - 0",
        ] {
            assert_eq!(
                Position::decode(&Cursor(Bytes::copy_from_slice(text.as_bytes()))),
                None,
                "{text:?}"
            );
        }
    }

    #[test]
    fn finished_segments_are_read_in_order_and_the_minute_being_written_waits() {
        let h = Harness::new();
        h.write(&seg(MINUTE, 1), &line("b"));
        h.write(
            &seg(MINUTE, 0),
            &(line("T1548.003_sudo") + &line("hyperi_canary")),
        );
        h.write(&seg(MINUTE + 2, 0), &line("unfinished"));
        let (mut run, mut rx) = h.run(Cursors::new());
        run.poll().unwrap();
        let envelopes = sent(&mut rx);
        assert_eq!(keys(&envelopes), ["T1548.003_sudo", "hyperi_canary", "b"]);
        let first = envelopes[1].record.as_ref().unwrap();
        assert_eq!(&*first.stamp.source.kind, "hyperi_audit");
        assert_eq!(first.event["host"], "mac");
        assert_eq!(
            first.time,
            OffsetDateTime::parse("2026-11-20T02:33:08.811699Z", &Rfc3339).ok()
        );
        let last = Position::decode(&envelopes.last().unwrap().cursor).unwrap();
        assert_eq!(last.done, Some(seg(MINUTE, 1)));

        let (mut again, mut replay) = h.run(Cursors::new());
        again.poll().unwrap();
        assert_eq!(
            sent(&mut replay)[1].record.as_ref().unwrap().id,
            first.id,
            "a record read again keeps its id"
        );
    }

    /// A segment by its minute and part.
    type Segment = (i64, u32);

    #[test]
    fn a_segment_is_finished_once_a_later_one_exists_or_its_minute_has_passed() {
        // Past the clock, as names are after it steps back.
        let ahead = MINUTE + 9;
        // (segments as minute and part, clock minute, keys read)
        let cases: [(&[Segment], i64, &[&str]); 6] = [
            (&[(MINUTE + 2, 0)], MINUTE + 2, &[]),
            (&[(MINUTE + 2, 0), (MINUTE + 2, 1)], MINUTE + 2, &["2.0"]),
            (&[(MINUTE + 1, 0)], MINUTE + 2, &["1.0"]),
            (&[(ahead, 0)], MINUTE + 2, &[]),
            (&[(ahead, 0), (ahead, 1)], MINUTE + 2, &["9.0"]),
            (&[(ahead, 0), (ahead, 1)], ahead + 1, &["9.0", "9.1"]),
        ];
        for (segments, minute, read) in cases {
            let h = Harness::new();
            for &(m, part) in segments {
                h.write(&seg(m, part), &line(&format!("{}.{part}", m - MINUTE)));
            }
            h.clock.store(minute * 60, Ordering::Relaxed);
            let (mut run, mut rx) = h.run(Cursors::new());
            run.poll().unwrap();
            assert_eq!(keys(&sent(&mut rx)), read, "{segments:?} at {minute}");
            assert_eq!(
                run.emit.stats.snapshot("audit").errors,
                0,
                ".last is left alone"
            );
        }
    }

    #[test]
    fn a_stored_cursor_resumes_mid_segment_and_a_bad_one_reads_again_with_a_gap() {
        let h = Harness::new();
        let (first, second) = (line("a"), line("b"));
        h.write(&seg(MINUTE, 0), &(first.clone() + &second));
        let at = Position {
            segment: seg(MINUTE, 0),
            offset: u64::try_from(first.len()).unwrap(),
            done: None,
            dropped: 0,
        };
        let cursors = |cursor: Cursor| HashMap::from([(stream(), cursor)]);
        let (mut run, mut rx) = h.run(cursors(at.encode()));
        run.poll().unwrap();
        assert_eq!(keys(&sent(&mut rx)), ["b"]);

        // The writer started again in the same minute, so it opened the next parts.
        h.write(&seg(MINUTE, 1), &line("c"));
        h.write(&seg(MINUTE, 2), &line("d"));
        let whole = Position {
            segment: seg(MINUTE, 0),
            offset: u64::try_from(first.len() + second.len()).unwrap(),
            done: Some(seg(MINUTE, 0)),
            dropped: 0,
        };
        let (mut run, mut rx) = h.run(cursors(whole.encode()));
        run.poll().unwrap();
        assert_eq!(keys(&sent(&mut rx)), ["c", "d"], "part 0 is not read again");

        let (mut run, mut rx) = h.run(cursors(Cursor(Bytes::from_static(b"s=journal"))));
        run.poll().unwrap();
        assert_eq!(
            keys(&sent(&mut rx)),
            ["cursor_unreadable", "a", "b", "c", "d"]
        );
    }

    #[test]
    fn a_spool_line_reads_past_a_byte_order_mark_and_an_invalid_byte() {
        let cases: &[(&[u8], Result<Value, &str>)] = &[
            (b"{\"key\":\"a\"}", Ok(serde_json::json!({"key": "a"}))),
            (
                b"\xEF\xBB\xBF{\"key\":\"a\"}",
                Ok(serde_json::json!({"key": "a"})),
            ),
            (
                b"{\"key\":\"caf\xE9\"}",
                Ok(serde_json::json!({"key": "caf\u{fffd}"})),
            ),
            (b"[1]", Err("not a JSON object")),
            (b"{not json", Err("not JSON")),
            (b"{\xFF", Err("not JSON")),
        ];
        for (line, wanted) in cases {
            match (parse_line(line), wanted) {
                (Ok(event), Ok(wanted)) => assert_eq!(&event, wanted, "{line:?}"),
                (Err(why), Err(wanted)) => assert!(why.contains(wanted), "{line:?}: {why}"),
                (got, _) => panic!("{line:?}: {got:?}"),
            }
        }
    }

    #[test]
    fn bad_lines_are_dropped_and_counted_and_the_rest_of_the_segment_is_read() {
        let h = Harness::new();
        let own =
            "{\"key\":\"syslog\",\"process\":\"hyperi-agent\",\"uid\":0,\"message\":\"trust\"}\n";
        let long = format!("{{\"key\":\"{}\"}}\n", "x".repeat(MAX_LINE_BYTES));
        let lines = [
            line("a"),
            "{not json\n".into(),
            "[1]\n".into(),
            own.into(),
            long,
            line("b"),
        ];
        h.write(&seg(MINUTE, 0), &lines.concat());
        let (mut run, mut rx) = h.run(Cursors::new());
        run.poll().unwrap();
        assert_eq!(keys(&sent(&mut rx)), ["a", "line_too_long", "b"]);
        let counts = run.emit.stats.snapshot("audit");
        assert_eq!((counts.read, counts.dropped, counts.errors), (6, 4, 2));
    }

    #[test]
    fn a_line_still_being_written_waits_and_one_cut_off_for_a_minute_is_a_gap() {
        let h = Harness::new();
        h.write(&seg(MINUTE + 1, 0), &(line("a") + "{\"key\":\"half"));
        let (mut run, mut rx) = h.run(Cursors::new());
        run.poll().unwrap();
        assert_eq!(keys(&sent(&mut rx)), ["a"]);
        assert_eq!(
            run.position.done, None,
            "not done while its last line may still come"
        );

        h.write(&seg(MINUTE + 1, 0), "\"}\n");
        run.poll().unwrap();
        assert_eq!(keys(&sent(&mut rx)), ["half"]);

        // A later segment means the writer closed this one, so its cut-off line goes at once.
        h.write(&seg(MINUTE + 1, 1), "{\"key\":\"cut");
        h.write(&seg(MINUTE + 1, 2), &line("c"));
        run.poll().unwrap();
        assert_eq!(keys(&sent(&mut rx)), ["segment_cut_off", "c"]);

        // The newest segment's cut-off line goes a minute after its own.
        h.write(&seg(MINUTE + 1, 2), "{\"key\":\"cut");
        run.poll().unwrap();
        assert_eq!(keys(&sent(&mut rx)), Vec::<String>::new());
        h.clock.store((MINUTE + 3) * 60, Ordering::Relaxed);
        run.poll().unwrap();
        assert_eq!(keys(&sent(&mut rx)), ["segment_cut_off"]);
        assert_eq!(run.position.done, Some(seg(MINUTE + 1, 2)));
    }

    #[test]
    fn no_spool_folder_reads_nothing_and_says_so_once() {
        let h = Harness::new();
        fs::remove_dir_all(h.dir.path().join("spool/audit")).unwrap();
        let (mut run, mut rx) = h.run(Cursors::new());
        run.poll().unwrap();
        run.poll().unwrap();
        assert_eq!(keys(&sent(&mut rx)), Vec::<String>::new());
        assert_eq!(run.emit.stats.snapshot("audit").errors, 1);

        // An integration older than the stream isn't a fault.
        let (mut run, _rx) = h.run(Cursors::new());
        Arc::get_mut(&mut run.config).unwrap().stream = HyperiAuditStream::Files;
        run.poll().unwrap();
        assert!(run.failing.folder);
        assert_eq!(run.emit.stats.snapshot("files").errors, 0);
    }

    #[test]
    fn a_segment_deleted_before_it_was_read_whole_is_a_gap() {
        let h = Harness::new();
        h.write(&seg(MINUTE, 0), &line("a"));
        h.write(&seg(MINUTE + 1, 0), &line("b"));
        h.clock.store((MINUTE + 1) * 60, Ordering::Relaxed);
        let (mut run, mut rx) = h.run(Cursors::new());
        run.poll().unwrap();
        assert_eq!(keys(&sent(&mut rx)), ["a"]);

        // The cap takes the two oldest before the agent gets to the second.
        let spool = h.dir.path().join("spool/audit");
        fs::remove_file(spool.join(seg(MINUTE, 0))).unwrap();
        fs::remove_file(spool.join(seg(MINUTE + 1, 0))).unwrap();
        h.write(&seg(MINUTE + 2, 0), &line("c"));
        h.clock.store(NOW + 60, Ordering::Relaxed);
        run.poll().unwrap();
        let envelopes = sent(&mut rx);
        assert_eq!(keys(&envelopes), ["spool_segment_deleted", "c"]);
        assert_eq!(
            envelopes[0].record.as_ref().unwrap().event["segment"],
            seg(MINUTE + 1, 0),
            "the one read whole is not a gap"
        );
    }

    #[test]
    fn a_segment_deleted_once_listed_is_a_gap_from_where_reading_stopped() {
        let h = Harness::new();
        let offset = u64::try_from(line("a").len()).unwrap();
        let name = seg(MINUTE, 0);
        h.write(&seg(MINUTE + 1, 0), &line("c"));
        let stored = Position {
            segment: name.clone(),
            offset,
            done: None,
            dropped: 0,
        };
        let (mut run, mut rx) = h.run(Cursors::from([(stream(), stored.encode())]));
        let spool = h.dir.path().join("spool/audit");
        let read_on = run.read_segment(&spool, &name, true).unwrap();
        assert!(read_on, "the segments after it are read at once");
        run.poll().unwrap();
        let envelopes = sent(&mut rx);
        assert_eq!(keys(&envelopes), ["spool_segment_deleted", "c"]);
        let gap = &envelopes[0].record.as_ref().unwrap().event;
        assert_eq!(gap["lost_after_offset"], offset);
    }

    #[test]
    fn a_part_read_segment_deleted_while_the_agent_was_stopped_is_a_gap() {
        let h = Harness::new();
        let first = line("a");
        h.write(&seg(MINUTE + 1, 0), &line("c"));
        let stored = Position {
            segment: seg(MINUTE, 0),
            offset: u64::try_from(first.len()).unwrap(),
            done: None,
            dropped: 0,
        };
        let (mut run, mut rx) = h.run(Cursors::from([(stream(), stored.encode())]));
        run.poll().unwrap();
        let envelopes = sent(&mut rx);
        assert_eq!(keys(&envelopes), ["spool_segment_deleted", "c"]);
        let gap = &envelopes[0].record.as_ref().unwrap().event;
        assert_eq!(gap["segment"], seg(MINUTE, 0));
        assert_eq!(gap["lost_after_offset"], first.len());
    }

    /// A `.dropped` as the integration writes it: the total, then each segment and its records.
    fn dropped(total: u64, named: &[(i64, u64)]) -> String {
        let line = |segment: &str, records: u64| {
            format!(
                "{{\"time\":\"2026-12-26T02:00:00Z\",\"segment\":\"{segment}\",\"records\":{records}}}\n"
            )
        };
        named
            .iter()
            .fold(line("", total), |text, (minute, records)| {
                text + &line(&seg(*minute, 0), *records)
            })
    }

    impl Harness {
        fn drop_file(&self, text: &str) {
            fs::write(self.dir.path().join("spool/audit/.dropped"), text).unwrap();
        }
    }

    /// The records lost, the first and the last segment of each gap record sent.
    fn losses(receiver: &mut mpsc::Receiver<Envelope>) -> Vec<(u64, Value, Value)> {
        sent(receiver)
            .into_iter()
            .filter_map(|e| e.record)
            .filter(|r| r.event["reason"] == "spool_records_dropped")
            .map(|r| {
                let of = |field: &str| r.event[field].clone();
                (
                    of("lost_records").as_u64().unwrap(),
                    of("first_segment"),
                    of("last_segment"),
                )
            })
            .collect()
    }

    #[test]
    fn records_dropped_while_the_agent_was_stopped_are_one_gap() {
        let h = Harness::new();
        h.drop_file(&dropped(40, &[(MINUTE - 9, 40)]));
        let (mut run, mut rx) = h.run(Cursors::new());
        run.poll().unwrap();
        assert_eq!(losses(&mut rx), [], "from before the stream was first read");
        let cursor = run.position.encode();

        let named = [(MINUTE - 9, 40), (MINUTE - 3, 5), (MINUTE - 2, 6)];
        h.drop_file(&dropped(51, &named));
        let (mut run, mut rx) = h.run(Cursors::from([(stream(), cursor)]));
        run.poll().unwrap();
        run.poll().unwrap();
        let gap = (11, seg(MINUTE - 3, 0).into(), seg(MINUTE - 2, 0).into());
        assert_eq!(losses(&mut rx), [gap], "once, and only the rise");
        assert_eq!(run.position.dropped, 51, "kept in the cursor");

        h.drop_file(&dropped(3, &[(MINUTE - 1, 3)]));
        run.poll().unwrap();
        let gap = (3, seg(MINUTE - 1, 0).into(), seg(MINUTE - 1, 0).into());
        assert_eq!(losses(&mut rx), [gap], "a lower total is a new file");

        h.drop_file(&dropped(5003, &[(MINUTE, 2)]));
        run.poll().unwrap();
        let gap = (5000, Value::Null, seg(MINUTE, 0).into());
        assert_eq!(losses(&mut rx), [gap], "more than the file still names");

        // Gone and back, as while it is made again.
        fs::remove_file(h.dir.path().join("spool/audit/.dropped")).unwrap();
        run.poll().unwrap();
        h.drop_file(&dropped(5004, &[(MINUTE, 2), (MINUTE + 1, 1)]));
        run.poll().unwrap();
        let name = Value::from(seg(MINUTE + 1, 0));
        assert_eq!(losses(&mut rx), [(1, name.clone(), name)]);
    }

    #[test]
    fn segments_deleted_while_a_running_agent_is_behind_are_one_gap_with_their_count() {
        let h = Harness::new();
        for (minute, key) in [(0, "a"), (1, "b"), (2, "c"), (3, "d")] {
            h.write(&seg(MINUTE + minute, 0), &line(key));
        }
        h.clock.store((MINUTE + 4) * 60 + 30, Ordering::Relaxed);
        let (mut run, mut rx) = h.run(Cursors::new());
        run.poll().unwrap();
        assert_eq!(keys(&sent(&mut rx)), ["a", "b", "c", "d"]);

        // The cap names and deletes two of the next three between the listing and the read.
        for minute in 4..7 {
            h.write(&seg(MINUTE + minute, 0), &line("late"));
        }
        h.clock.store((MINUTE + 8) * 60, Ordering::Relaxed);
        let dir = h.dir.path().join("spool/audit");
        let listed = list_segments(&dir).unwrap();
        run.unread
            .extend(listed.range(seg(MINUTE + 4, 0)..).cloned());
        h.drop_file(&dropped(7, &[(MINUTE + 4, 3), (MINUTE + 5, 4)]));
        for minute in [4, 5] {
            fs::remove_file(dir.join(seg(MINUTE + minute, 0))).unwrap();
        }
        for name in listed.range(seg(MINUTE + 4, 0)..) {
            assert!(run.read_segment(&dir, name, true).unwrap());
        }
        run.poll().unwrap();
        let envelopes = sent(&mut rx);
        assert_eq!(keys(&envelopes), ["spool_records_dropped", "late"]);
        let gap = envelopes.iter().find_map(|e| {
            let event = &e.record.as_ref()?.event;
            event["lost_records"].as_u64()
        });
        assert_eq!(gap, Some(7));
    }

    #[test]
    fn a_segment_named_but_not_yet_deleted_is_read_and_told_once() {
        let h = Harness::new();
        h.write(&seg(MINUTE, 0), &line("a"));
        h.write(&seg(MINUTE + 1, 0), &line("b"));
        h.clock.store(MINUTE * 60, Ordering::Relaxed);
        h.drop_file("");
        let (mut run, mut rx) = h.run(Cursors::new());
        h.drop_file(&dropped(1, &[(MINUTE, 1)]));
        run.poll().unwrap();
        assert_eq!(keys(&sent(&mut rx)), ["spool_records_dropped", "a"]);
        fs::remove_file(h.dir.path().join("spool/audit").join(seg(MINUTE, 0))).unwrap();
        run.poll().unwrap();
        assert_eq!(keys(&sent(&mut rx)), Vec::<String>::new());
    }

    #[test]
    fn a_count_that_did_not_read_at_first_starts_where_it_does() {
        let h = Harness::new();
        h.drop_file("{");
        let (mut run, mut rx) = h.run(Cursors::new());
        h.drop_file(&dropped(9, &[(MINUTE - 1, 9)]));
        run.poll().unwrap();
        assert_eq!(losses(&mut rx), [], "from before the stream was first read");
        h.drop_file(&dropped(11, &[(MINUTE - 1, 9), (MINUTE, 2)]));
        run.poll().unwrap();
        let name = Value::from(seg(MINUTE, 0));
        assert_eq!(losses(&mut rx), [(2, name.clone(), name)]);
    }

    #[test]
    fn what_the_file_no_longer_names_is_older_than_a_segment_read_whole() {
        let h = Harness::new();
        h.drop_file(&dropped(5000, &[(MINUTE - 5, 3), (MINUTE - 1, 9)]));
        let old = Cursor(Bytes::from(format!("1 {0} 0 {0} 0", seg(MINUTE - 5, 0))));
        let (mut run, mut rx) = h.run(Cursors::from([(stream(), old)]));
        run.poll().unwrap();
        let name = Value::from(seg(MINUTE - 1, 0));
        assert_eq!(losses(&mut rx), [(9, name.clone(), name)]);
    }

    #[test]
    fn a_segment_read_whole_or_reported_already_is_not_lost_again() {
        let h = Harness::new();
        h.write(&seg(MINUTE, 0), &(line("a") + &line("b")));
        h.write(&seg(MINUTE + 1, 0), &line("c"));
        h.clock.store((MINUTE + 1) * 60, Ordering::Relaxed);
        let (mut run, mut rx) = h.run(Cursors::new());
        run.poll().unwrap();
        assert_eq!(keys(&sent(&mut rx)), ["a", "b"]);

        // The first was read whole, though the cursor file does not name it yet.
        h.drop_file(&dropped(2, &[(MINUTE, 2)]));
        run.poll().unwrap();
        assert_eq!(keys(&sent(&mut rx)), Vec::<String>::new());

        // The second was only listed, and the count stands for it alone.
        h.drop_file(&dropped(3, &[(MINUTE, 2), (MINUTE + 1, 1)]));
        fs::remove_file(h.dir.path().join("spool/audit").join(seg(MINUTE + 1, 0))).unwrap();
        run.poll().unwrap();
        assert_eq!(keys(&sent(&mut rx)), ["spool_records_dropped"]);
    }

    #[test]
    fn a_dropped_file_needs_its_total_and_a_damaged_one_is_reported_once() {
        let named = |minute, records| Drop {
            segment: seg(minute, 0),
            records,
        };
        let text = dropped(70, &[(MINUTE, 4), (MINUTE + 1, 6)]);
        let drops = Drops::parse(&text).unwrap();
        assert_eq!(drops.total, 70);
        assert_eq!(drops.named, [named(MINUTE, 4), named(MINUTE + 1, 6)]);
        let (_, no_total) = text.split_once('\n').unwrap();
        assert_eq!(Drops::parse(no_total), None);
        assert_eq!(Drops::parse(""), Some(Drops::default()));
        let torn = format!("{text}{{\"time\":\"2026");
        assert_eq!(
            Drops::parse(&torn),
            Some(drops),
            "the last line half written"
        );
        let huge = dropped(u64::MAX, &[(MINUTE, u64::MAX), (MINUTE + 1, 1)]);
        assert_eq!(Drops::parse(&huge).unwrap().last(u64::MAX).len(), 2);

        let h = Harness::new();
        let (mut run, mut rx) = h.run(Cursors::new());
        for bad in [
            "{",
            "[]\n",
            "{\"segment\":\"\",\"records\":-1}\n",
            "{\"records\":1}\n",
        ] {
            h.drop_file(bad);
            run.poll().unwrap();
        }
        assert_eq!(losses(&mut rx), []);
        assert_eq!(run.emit.stats.snapshot("audit").errors, 1);
        assert_eq!(run.position.dropped, 0);
    }

    #[test]
    fn the_cursor_file_names_only_what_is_stored_and_is_written_again_when_deleted() {
        let h = Harness::new();
        h.write(&seg(MINUTE, 0), &line("a"));
        h.write(&seg(MINUTE + 1, 0), &line("b"));
        let (mut run, mut rx) = h.run(Cursors::new());
        run.poll().unwrap();
        let envelopes = sent(&mut rx);
        run.sync_cursor_file();
        assert_eq!(h.cursor_file(), None, "nothing is stored yet");

        // Stored up to the first segment's end, not the second's.
        let first_done = envelopes
            .iter()
            .find(|e| Position::decode(&e.cursor).unwrap().done == Some(seg(MINUTE, 0)))
            .unwrap();
        h.store(&first_done.cursor);
        run.sync_cursor_file();
        assert_eq!(h.cursor_file(), Some(format!("{}\n", seg(MINUTE, 0))));

        // Deleted, it is written again.
        fs::remove_file(h.dir.path().join("cursor/hyperi-agent.audit")).unwrap();
        run.sync_cursor_file();
        assert_eq!(h.cursor_file(), Some(format!("{}\n", seg(MINUTE, 0))));

        h.store(&envelopes.last().unwrap().cursor);
        run.sync_cursor_file();
        assert_eq!(
            h.cursor_file(),
            Some(format!("{}\n", seg(MINUTE, 0))),
            "the newest segment waits for a later one"
        );
        h.write(&seg(MINUTE + 2, 0), &line("c"));
        run.poll().unwrap();
        run.sync_cursor_file();
        assert_eq!(h.cursor_file(), Some(format!("{}\n", seg(MINUTE + 1, 0))));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(h.dir.path().join("cursor/hyperi-agent.audit"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn a_clock_step_back_appends_to_a_segment_the_cursor_file_has_not_named() {
        let h = Harness::new();
        h.write(&seg(MINUTE, 0), &line("a"));
        h.clock.store((MINUTE + 1) * 60 + 30, Ordering::Relaxed);
        let (mut run, mut rx) = h.run(Cursors::new());
        run.poll().unwrap();
        assert_eq!(keys(&sent(&mut rx)), ["a"]);
        h.store(&run.position.encode());
        run.sync_cursor_file();
        assert_eq!(h.cursor_file(), None, "the newest segment is never named");

        // Back 40 seconds into the writer's last minute, with no record between: it appends to
        // the segment the agent read whole, which the forwarder has kept.
        h.clock.store(MINUTE * 60 + 50, Ordering::Relaxed);
        h.write(&seg(MINUTE, 0), &line("late"));
        run.poll().unwrap();
        assert_eq!(
            keys(&sent(&mut rx)),
            Vec::<String>::new(),
            "its minute again"
        );

        // The writer keeps its minute and opens the next part.
        h.write(&seg(MINUTE, 1), &line("b"));
        run.poll().unwrap();
        assert_eq!(
            keys(&sent(&mut rx)),
            ["late"],
            "from the offset, nothing sent twice"
        );
        run.sync_cursor_file();
        assert_eq!(h.cursor_file(), None, "`late` is not stored yet");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let spool = h.dir.path().join("spool/audit");
            fs::set_permissions(&spool, fs::Permissions::from_mode(0o000)).unwrap();
            run.sync_cursor_file();
            fs::set_permissions(&spool, fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(h.cursor_file(), None, "nor is it known with no size");
        }
        h.store(&run.position.encode());
        run.sync_cursor_file();
        assert_eq!(h.cursor_file(), Some(format!("{}\n", seg(MINUTE, 0))));
        h.clock.store((MINUTE + 1) * 60, Ordering::Relaxed);
        run.poll().unwrap();
        assert_eq!(keys(&sent(&mut rx)), ["b"]);
    }

    async fn next(rx: &mut mpsc::Receiver<Envelope>) -> Envelope {
        tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .unwrap()
            .unwrap()
    }

    #[test]
    fn the_integration_forwards_unless_its_config_get_reads_false() {
        /// The managed preferences, the config file and whether it forwards.
        type Case<'a> = (Option<String>, Option<&'a [u8]>, bool);
        let plist = |forward: &str| {
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
                 {forward}</dict></plist>\n"
            )
        };
        let mut long = b"# a comment\n# caf\xe9\n".repeat(10_000);
        long.extend(b"forward=false\n");
        let off = "<key>forward</key><false/>";
        let empty = "<key>forward</key><string></string>";
        let cases: [Case<'_>; 10] = [
            (Some(plist(empty)), Some(b"forward=false\n"), false),
            (None, Some(&long), false),
            (None, None, true),
            (None, Some(b"receiver_address=x\nforward=false\n"), false),
            (None, Some(b"forward=\n"), true),
            (None, Some(b"# forward=false\nforward=true\n"), true),
            (None, Some(b"a=b\r\nforward=false\r\n"), false),
            (Some(plist(off)), Some(b"forward=true\n"), false),
            (
                Some(plist("<key>forward</key><true/>")),
                Some(b"forward=false\n"),
                true,
            ),
            (Some(plist("")), Some(b"forward=false\n"), false),
        ];
        for (n, (managed, config, want)) in cases.into_iter().enumerate() {
            // Managed preferences are read through macOS's plutil.
            if managed.is_some() && !cfg!(target_os = "macos") {
                continue;
            }
            let dir = tempfile::tempdir().unwrap();
            let settings = [dir.path().join("managed.plist"), dir.path().join("config")];
            if let Some(text) = &managed {
                fs::write(&settings[0], text).unwrap();
            }
            if let Some(text) = config {
                fs::write(&settings[1], text).unwrap();
            }
            assert_eq!(integration_forwards(&settings), want, "case {n}");
        }
    }

    #[test]
    fn each_spool_has_the_dataset_of_its_kind_of_log() {
        assert_eq!(dataset_of(HyperiAuditStream::Audit).as_str(), "macos.audit");
        assert_eq!(dataset_of(HyperiAuditStream::Files).as_str(), "macos.audit");
        assert_eq!(dataset_of(HyperiAuditStream::Syslog).as_str(), "macos.log");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_running_source_reads_as_segments_finish_and_writes_what_is_stored() {
        let h = Harness::new();
        h.write(&seg(MINUTE + 1, 0), &line("a"));
        fs::write(h.dir.path().join("config"), "forward=false\n").unwrap();
        let clock = Arc::clone(&h.clock);
        let registry = Arc::new(agent_core::source_stats::SourceRegistry::default());
        let source = HyperiAuditSource::new(SpoolConfig {
            name: "audit".into(),
            stream: HyperiAuditStream::Audit,
            dir: h.dir.path().to_owned(),
            settings: [
                h.dir.path().join("managed.plist"),
                h.dir.path().join("config"),
            ],
            poll: Duration::from_millis(10),
            clock: Arc::new(move || clock.load(Ordering::Relaxed)),
            host: Host {
                id: None,
                name: "h".into(),
                os: "macos".into(),
                via: None,
            },
            agent: AgentInfo {
                version: "0".into(),
                id: "a".into(),
            },
        });
        let (out, mut rx) = mpsc::channel(16);
        let shutdown = CancellationToken::new();
        let task = source.spawn(SourceCtx {
            cursors: Cursors::new(),
            stored: StoredCursors::shared(Arc::clone(&h.stored)),
            out,
            shutdown: shutdown.clone(),
            start_no: 1,
            registry: Arc::clone(&registry),
        });
        let mut done = None;
        while done.is_none() {
            let envelope = next(&mut rx).await;
            if Position::decode(&envelope.cursor).unwrap().done.is_some() {
                done = Some(envelope.cursor);
            }
        }
        h.store(&done.unwrap());

        h.write(&seg(MINUTE + 2, 0), &line("b"));
        h.clock.store(NOW + 60, Ordering::Relaxed);
        let record = loop {
            if let Some(record) = next(&mut rx).await.record {
                break record;
            }
        };
        assert_eq!(record.event["key"], "b", "read once its minute passed");
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while h.cursor_file().is_none() && std::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            h.cursor_file(),
            Some(format!("{}\n", seg(MINUTE + 1, 0))),
            "named once a later segment exists"
        );
        shutdown.cancel();
        task.await.unwrap().unwrap();
        let errors = registry.source("audit").snapshot("audit").errors;
        assert_eq!(errors, 0, "the integration sends nothing itself");
    }
}
