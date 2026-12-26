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
//! `seg.<unix minute>.<part>.ndjson`. From v0.2.1 a name never sorts below one written before it:
//! after the clock steps back, the writer keeps the last minute and opens the next part. A segment
//! is finished once a later one exists or its minute has passed. The source reads finished
//! segments in name order, the order the integration's forwarder sorts them in. It skips `.last`,
//! and `raw.fifo`, where a second reader would take records from the integration's tagger.
//!
//! The stream's cursor is a position in the spool: the segment being read, the bytes read of it,
//! and the newest segment read to its end. Once the pipeline has stored that last one and a later
//! segment exists, it goes in the integration's cursor file for the agent, so the forwarder deletes
//! only segments the agent has kept. The newest segment waits, because after a clock step back
//! the writer appends to it, and those lines are read from the offset. A segment deleted before
//! the agent read it, as the integration's spool cap does when the agent falls behind, is a gap
//! record.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agent_core::config::{HyperiAuditSection, HyperiAuditStream};
use agent_core::cursor::{Cursor, StreamId, replace_private_file};
use agent_core::lines::{Line, read_capped_line};
use agent_core::record::{AgentInfo, Host, Record};
use agent_core::source::{Emitter, Halt, Source, SourceCtx, SourceError};
use bytes::Bytes;
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::runtime::Handle;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::{Skipped, is_own};

/// The macOS endpoint integration's state folder: root's alone, so only a root agent reads it.
pub const STATE_DIR: &str = "/var/db/hyperi-audit";

/// The file its installer writes in [`STATE_DIR`].
pub const INSTALLED: &str = "installed.sha";

/// The longest spool line read. A longer one is dropped with a gap record.
pub const MAX_LINE_BYTES: usize = 1 << 20;

/// How often the spool is listed and the cursor file brought up to date.
const POLL: Duration = Duration::from_secs(2);

/// The output name the integration's `outputs=hyperi-agent` waits on, in its cursor file names.
const OUTPUT: &str = "hyperi-agent";

/// Where the integration's `config_get` reads a setting: managed preferences, then its config
/// file of `KEY=value` lines.
const SETTINGS: [&str; 2] = [
    "/Library/Managed Preferences/io.hyperi.audit.plist",
    "/Library/Application Support/HyperI/audit/config",
];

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
        let stream = StreamId(format!("hyperi_audit:{}", config.name));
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
}

impl Position {
    /// Before the oldest segment.
    const fn oldest() -> Self {
        Self {
            segment: String::new(),
            offset: 0,
            done: None,
        }
    }

    fn encode(&self) -> Cursor {
        let name = |s: &str| if s.is_empty() { "-" } else { s }.to_owned();
        let text = format!(
            "{FORMAT} {} {} {}",
            name(&self.segment),
            self.offset,
            name(self.done.as_deref().unwrap_or_default()),
        );
        Cursor(Bytes::from(text))
    }

    /// The position a stored cursor holds, or none when it holds none.
    fn decode(cursor: &Cursor) -> Option<Self> {
        let text = std::str::from_utf8(&cursor.0).ok()?;
        let parts: Vec<&str> = text.split(' ').collect();
        let [FORMAT, segment, offset, done] = parts.as_slice() else {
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
        })
    }
}

struct Run {
    config: Arc<SpoolConfig>,
    emit: Emitter,
    ctx: SourceCtx,
    position: Position,
    /// Segments listed and not yet read to their end, so one deleted unread is reported.
    unread: BTreeSet<String>,
    /// Whether the spool folder was missing at the last look, so it is reported once.
    missing: bool,
    /// Whether the last cursor file write failed, so a failure is reported once.
    cursor_file_failing: bool,
    /// The newest segment at the last look, which the cursor file never names.
    newest: Option<String>,
    skipped: Skipped,
}

impl Run {
    fn new(config: Arc<SpoolConfig>, stream: StreamId, ctx: SourceCtx) -> Self {
        Self {
            emit: Emitter::new(
                "hyperi_audit",
                &config.name,
                stream,
                (&config.host, &config.agent),
                &ctx,
            ),
            config,
            ctx,
            position: Position::oldest(),
            unread: BTreeSet::new(),
            missing: false,
            cursor_file_failing: false,
            newest: None,
            skipped: Skipped::default(),
        }
    }

    fn run(mut self, handle: &Handle) -> Result<(), SourceError> {
        let ran = self.follow(handle);
        Halt::end(ran, &self.config.name)
    }

    fn follow(&mut self, handle: &Handle) -> Result<(), Halt> {
        let outputs = integration_outputs(&self.config.settings);
        if !outputs.iter().any(|output| output == OUTPUT) {
            let text = format!(
                "the macOS endpoint integration's outputs are `{}`, which leave out {OUTPUT}, \
                 so its forwarder deletes segments the agent has not read",
                outputs.join(",")
            );
            tracing::warn!(source = %self.config.name, "{text}");
            self.emit.stats.note_error(&text);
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
    fn starting_position(&self) -> Result<Position, Halt> {
        let Some(stored) = self.ctx.cursors.get(&self.emit.stream) else {
            let position = Position::oldest();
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
        let position = Position::oldest();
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
                self.missing = false;
                listed
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !self.missing {
                    self.missing = true;
                    let text = format!("{} is missing: nothing to read yet", dir.display());
                    tracing::warn!(source = %self.config.name, "{text}");
                    self.emit.stats.note_error(&text);
                }
                return Ok(());
            }
            Err(e) => {
                return Err(Halt::Failed(format!("cannot list {}: {e}", dir.display())));
            }
        };
        self.report_deleted(&listed)?;
        for name in &listed {
            let unread = *name > self.position.segment
                || (*name == self.position.segment && self.position.done.as_ref() != Some(name));
            if unread {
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
                 forwarder does when its outputs leave out hyperi-agent"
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
        if stored.segment == done
            && fs::metadata(self.spool_dir().join(&done)).is_ok_and(|m| m.len() > stored.offset)
        {
            return;
        }
        let dir = self.config.dir.join("cursor");
        let name = format!("{OUTPUT}.{}", self.config.stream.as_str());
        let file = dir.join(&name);
        if read_capped(&file, 256).is_ok_and(|text| text.trim_end() == done) {
            return;
        }
        match replace_private_file(&dir, &name, format!("{done}\n").as_bytes()) {
            Ok(()) => self.cursor_file_failing = false,
            Err(e) => {
                if !self.cursor_file_failing {
                    let text = format!("cannot write {}: {e}", file.display());
                    tracing::warn!(source = %self.config.name, "{text}");
                    self.emit.stats.note_error(&text);
                }
                self.cursor_file_failing = true;
            }
        }
    }
}

/// The integration's `outputs`, read as its `config_get` reads them from `[managed, config]`,
/// else its default, `syslog`.
fn integration_outputs([managed, config]: &[PathBuf; 2]) -> Vec<String> {
    let from_managed = || {
        let out = std::process::Command::new("/usr/bin/plutil")
            .env_clear()
            .args(["-extract", "outputs", "raw", "-o", "-"])
            .arg(managed)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()
            .filter(|out| out.status.success())?;
        Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    };
    let from_config = || {
        read_capped(config, 64 << 10)
            .ok()?
            .lines()
            .find_map(|line| line.strip_prefix("outputs=").map(str::to_owned))
    };
    let value = managed
        .is_file()
        .then(from_managed)
        .flatten()
        .filter(|v| !v.is_empty())
        .or_else(from_config)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "syslog".to_owned());
    value
        .split([',', ' '])
        .filter(|output| !output.is_empty())
        .map(str::to_owned)
        .collect()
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
        StreamId("hyperi_audit:audit".into())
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
            Position::oldest(),
            Position {
                segment: seg(MINUTE, 1),
                offset: 4096,
                done: Some(seg(MINUTE, 0)),
            },
        ] {
            assert_eq!(Position::decode(&position.encode()), Some(position));
        }
        for text in [
            "",
            "2 - 0 -",
            "1 - 0",
            "1 0 - 0 -",
            "1 .last 0 -",
            "1 raw.fifo 0 -",
            "1 - -1 -",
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
        };
        let (mut run, mut rx) = h.run(Cursors::from([(stream(), stored.encode())]));
        run.poll().unwrap();
        let envelopes = sent(&mut rx);
        assert_eq!(keys(&envelopes), ["spool_segment_deleted", "c"]);
        let gap = &envelopes[0].record.as_ref().unwrap().event;
        assert_eq!(gap["segment"], seg(MINUTE, 0));
        assert_eq!(gap["lost_after_offset"], first.len());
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

        // Deleted, by hand or by a forwarder before v0.2.1: it is written again.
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
    fn the_integration_outputs_are_read_as_its_config_get_reads_them() {
        let plist = |outputs: &str| {
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
                 <key>outputs</key><string>{outputs}</string></dict></plist>\n"
            )
        };
        // (managed preferences, config file, outputs read)
        let cases: [(Option<String>, Option<&str>, &[&str]); 5] = [
            (None, None, &["syslog"]),
            (
                None,
                Some("receiver_address=x\noutputs=syslog,hyperi-agent\n"),
                &["syslog", "hyperi-agent"],
            ),
            (None, Some("outputs=\n"), &["syslog"]),
            (
                Some(plist("hyperi-agent")),
                Some("outputs=https\n"),
                &["hyperi-agent"],
            ),
            (
                Some(plist("")),
                Some("outputs=https hyperi-agent\n"),
                &["https", "hyperi-agent"],
            ),
        ];
        for (managed, config, want) in cases {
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
            assert_eq!(
                integration_outputs(&settings),
                want,
                "{managed:?} {config:?}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_running_source_reads_as_segments_finish_and_writes_what_is_stored() {
        let h = Harness::new();
        h.write(&seg(MINUTE + 1, 0), &line("a"));
        let clock = Arc::clone(&h.clock);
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
            registry: Arc::default(),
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
    }
}
