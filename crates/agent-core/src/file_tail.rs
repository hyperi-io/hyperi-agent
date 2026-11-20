// Project:   hyperi-agent
// File:      crates/agent-core/src/file_tail.rs
// Purpose:   Source that tails files matched by glob patterns
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Source that tails files matched by glob patterns.
//!
//! Each file is a stream named by its identity: device and inode (volume and file index on
//! Windows), or a hash of its first 1024 bytes. A renamed file keeps its position. The cursor
//! is the byte offset just past the last complete line handed to the pipeline.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use file_id::FileId;
use regex::Regex;
use time::OffsetDateTime;
use tokio::runtime::Handle;
use tokio::task::JoinHandle;

use crate::cursor::{Cursor, StreamId};
use crate::record::{AgentInfo, Host, Labels, Record, SourceInfo, derive_id};
use crate::source::{Envelope, Source, SourceCtx, SourceError};

/// Bytes hashed for a fingerprint identity, and re-read to spot a rewritten file.
pub const FINGERPRINT_BYTES: usize = 1024;

/// Where a file found at the first listing, with no stored position, starts. A file that
/// appears later is read from its first byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// At its current end.
    Now,
    /// At its first byte.
    Oldest,
}

/// Whether a path through a symbolic link is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Links {
    /// A link below the fixed part of a pattern, or a link as the file, is skipped.
    Skip,
    /// Links are followed.
    Follow,
}

/// How file bytes become text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// From the byte order mark, else UTF-8.
    Auto,
    /// UTF-8.
    Utf8,
    /// UTF-16, little-endian.
    Utf16Le,
    /// UTF-16, big-endian.
    Utf16Be,
}

/// How a file is told apart from others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identity {
    /// `Fingerprint` on Windows, where file ids are volatile, and on network file systems.
    /// `Native` elsewhere.
    Auto,
    /// Device and inode, or volume and file index.
    Native,
    /// A hash of the first [`FINGERPRINT_BYTES`]. A shorter file waits until it grows.
    Fingerprint,
}

/// One file tail source's settings.
#[derive(Debug, Clone)]
pub struct FileTailConfig {
    /// The configured source name.
    pub name: String,
    /// Glob patterns, `**` included.
    pub paths: Vec<String>,
    /// A line is kept only if it matches one of these, when any are given.
    pub include: Vec<Regex>,
    /// A line is dropped if it matches any of these.
    pub exclude: Vec<Regex>,
    /// How often the files already found are read.
    pub poll: Duration,
    /// How often `paths` are listed for new files.
    pub scan: Duration,
    /// Where a file with no stored cursor starts.
    pub start: Start,
    /// A longer line is cut to this many bytes and marked `truncated`.
    pub max_line_bytes: usize,
    /// Polls with no growth after which a file that left the glob is let go.
    pub release_after_idle_polls: u32,
    /// Whether symbolic links are read.
    pub links: Links,
    /// A file with no stored cursor, unmodified for this long, is not read.
    pub ignore_older: Option<Duration>,
    /// The stored cursor of a file missing this long is dropped.
    pub clean_removed: Duration,
    /// How file bytes become text.
    pub encoding: Encoding,
    /// How a file is told apart from others.
    pub identity: Identity,
    /// Stamped on every record.
    pub host: Host,
    /// Stamped on every record.
    pub agent: AgentInfo,
}

/// Tails files matched by glob patterns.
#[derive(Debug, Clone)]
pub struct FileTailSource {
    config: Arc<FileTailConfig>,
    prefix: String,
}

impl FileTailSource {
    /// A source for `config`.
    #[must_use]
    pub fn new(config: FileTailConfig) -> Self {
        let prefix = format!("file:{}:", config.name);
        Self {
            config: Arc::new(config),
            prefix,
        }
    }
}

impl Source for FileTailSource {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn owns(&self, stream: &StreamId) -> bool {
        stream.0.starts_with(&self.prefix)
    }

    fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
        let tail = Tail::new(Arc::clone(&self.config), self.prefix.clone(), ctx);
        let handle = Handle::current();
        tokio::task::spawn_blocking(move || {
            tail.run(&handle);
            Ok(())
        })
    }
}

/// The text layout of one file, settled from its byte order mark or the config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Text {
    Utf8,
    Utf16Le,
    Utf16Be,
}

impl Text {
    const fn unit(self) -> usize {
        match self {
            Self::Utf8 => 1,
            Self::Utf16Le | Self::Utf16Be => 2,
        }
    }

    const fn bom(self) -> &'static [u8] {
        match self {
            Self::Utf8 => &[0xEF, 0xBB, 0xBF],
            Self::Utf16Le => &[0xFF, 0xFE],
            Self::Utf16Be => &[0xFE, 0xFF],
        }
    }

    /// The layout and the length of the byte order mark at the head of a file.
    fn settle(encoding: Encoding, head: &[u8]) -> (Self, u64) {
        let fixed = match encoding {
            Encoding::Auto => None,
            Encoding::Utf8 => Some(Self::Utf8),
            Encoding::Utf16Le => Some(Self::Utf16Le),
            Encoding::Utf16Be => Some(Self::Utf16Be),
        };
        let candidates: &[Self] = match fixed {
            Some(ref text) => std::slice::from_ref(text),
            None => &[Self::Utf8, Self::Utf16Le, Self::Utf16Be],
        };
        for text in candidates {
            if head.starts_with(text.bom()) {
                return (*text, text.bom().len() as u64);
            }
        }
        (fixed.unwrap_or(Self::Utf8), 0)
    }

    /// Index of the first byte of the first newline, on a unit boundary.
    fn find_newline(self, bytes: &[u8]) -> Option<usize> {
        match self {
            Self::Utf8 => bytes.iter().position(|&b| b == b'\n'),
            Self::Utf16Le => (0..bytes.len() / 2)
                .map(|i| i * 2)
                .find(|&i| bytes[i] == b'\n' && bytes[i + 1] == 0),
            Self::Utf16Be => (0..bytes.len() / 2)
                .map(|i| i * 2)
                .find(|&i| bytes[i] == 0 && bytes[i + 1] == b'\n'),
        }
    }

    fn strip_carriage_return(self, bytes: &mut Vec<u8>) {
        let cr: &[u8] = match self {
            Self::Utf8 => b"\r",
            Self::Utf16Le => &[b'\r', 0],
            Self::Utf16Be => &[0, b'\r'],
        };
        if bytes.ends_with(cr) {
            bytes.truncate(bytes.len() - cr.len());
        }
    }

    fn decode(self, bytes: &[u8]) -> String {
        let units = |to_u16: fn([u8; 2]) -> u16| -> String {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| to_u16(*pair))
                .collect();
            String::from_utf16_lossy(&units)
        };
        match self {
            Self::Utf8 => String::from_utf8_lossy(bytes).into_owned(),
            Self::Utf16Le => units(u16::from_le_bytes),
            Self::Utf16Be => units(u16::from_be_bytes),
        }
    }
}

/// A hash of a file's first bytes, re-checked at every scan.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Head {
    len: usize,
    hash: String,
}

impl Head {
    fn of(bytes: &[u8]) -> Self {
        Self {
            len: bytes.len(),
            hash: derive_id(&[bytes]),
        }
    }
}

struct Tracked {
    path: PathBuf,
    file: File,
    text: Text,
    head: Head,
    /// Offset of the next byte read from `file`.
    read_at: u64,
    /// Offset just past the last complete line consumed: the cursor.
    consumed: u64,
    /// Bytes read past `consumed` that do not yet end in a newline.
    partial: Vec<u8>,
    /// Inside an over-long line whose head has been sent.
    skipping: bool,
    idle_polls: u32,
}

/// What a scan found at the head of a tracked file.
enum HeadCheck {
    Same,
    Rewritten,
}

struct Tail {
    config: Arc<FileTailConfig>,
    prefix: String,
    ctx: SourceCtx,
    tracked: HashMap<StreamId, Tracked>,
    /// Streams the last scan found.
    seen: HashSet<StreamId>,
    /// Streams with a stored cursor that scans have not found, and since when.
    missing: HashMap<StreamId, Instant>,
    last_scan: Option<Instant>,
}

/// The pipeline has closed. Not an error: the source stops.
struct Closed;

impl Tail {
    fn new(config: Arc<FileTailConfig>, prefix: String, ctx: SourceCtx) -> Self {
        Self {
            config,
            prefix,
            ctx,
            tracked: HashMap::new(),
            seen: HashSet::new(),
            missing: HashMap::new(),
            last_scan: None,
        }
    }

    /// Polls until shutdown or until the pipeline closes.
    fn run(mut self, handle: &Handle) {
        while !self.ctx.shutdown.is_cancelled() {
            let scan_due = self
                .last_scan
                .is_none_or(|at| at.elapsed() >= self.config.scan);
            if scan_due && self.scan().is_err() {
                return;
            }
            if self.read_all().is_err() {
                return;
            }
            let shutdown = self.ctx.shutdown.clone();
            let poll = self.config.poll;
            handle.block_on(async move {
                tokio::select! {
                    () = shutdown.cancelled() => {}
                    () = tokio::time::sleep(poll) => {}
                }
            });
        }
    }

    /// Re-checks tracked heads, lists the patterns, starts new files and drops cursors of
    /// files gone longer than `clean_removed`.
    fn scan(&mut self) -> Result<(), Closed> {
        let first = self.last_scan.is_none();
        self.last_scan = Some(Instant::now());

        let streams: Vec<StreamId> = self.tracked.keys().cloned().collect();
        for stream in streams {
            self.check_head(&stream)?;
        }

        let network = network_mounts();
        let mut seen = HashSet::new();
        for path in self.discover() {
            let fingerprint = match self.config.identity {
                Identity::Native => false,
                Identity::Fingerprint => true,
                Identity::Auto => cfg!(windows) || network.covers(&path),
            };
            let Some((stream, file)) = self.identify(&path, fingerprint) else {
                continue;
            };
            seen.insert(stream.clone());
            if let Some(tracked) = self.tracked.get_mut(&stream) {
                tracked.path = path;
            } else {
                self.track(stream, path, file, first)?;
            }
        }
        self.seen = seen;
        self.clean_removed()
    }

    fn read_all(&mut self) -> Result<(), Closed> {
        let streams: Vec<StreamId> = self.tracked.keys().cloned().collect();
        for stream in streams {
            // A file rewritten and grown past the read position looks like an append until
            // its head is compared, so the head is compared before any growth is read.
            let has_grown = self
                .tracked
                .get(&stream)
                .is_some_and(|t| t.file.metadata().is_ok_and(|m| m.len() > t.read_at));
            if has_grown {
                self.check_head(&stream)?;
            }
            let grew = self.read_stream(&stream)?;
            let Some(tracked) = self.tracked.get_mut(&stream) else {
                continue;
            };
            tracked.idle_polls = if grew { 0 } else { tracked.idle_polls + 1 };
            if !self.seen.contains(&stream)
                && tracked.idle_polls >= self.config.release_after_idle_polls
            {
                tracing::debug!(path = %tracked.path.display(), "file left the glob and went quiet; releasing it");
                self.release(&stream);
            }
        }
        Ok(())
    }

    /// Stops reading a stream, remembering where it got to for a later rediscovery.
    fn release(&mut self, stream: &StreamId) {
        if let Some(tracked) = self.tracked.remove(stream) {
            self.ctx
                .cursors
                .insert(stream.clone(), offset_cursor(tracked.consumed));
        }
    }

    /// Every file the patterns match, deduplicated, links skipped unless followed.
    fn discover(&self) -> BTreeSet<PathBuf> {
        let mut found = BTreeSet::new();
        for pattern in &self.config.paths {
            let paths = match glob::glob(pattern) {
                Ok(paths) => paths,
                Err(e) => {
                    tracing::error!(%pattern, error = %e, "bad glob pattern");
                    continue;
                }
            };
            let fixed = fixed_prefix(pattern);
            for path in paths.filter_map(Result::ok) {
                let readable = match self.config.links {
                    Links::Follow => path.is_file(),
                    Links::Skip => is_plain_file_below(&path, &fixed),
                };
                if readable {
                    found.insert(path);
                }
            }
        }
        found
    }

    /// The stream a file belongs to, with the file opened when that took opening it.
    fn identify(&self, path: &Path, fingerprint: bool) -> Option<(StreamId, Option<File>)> {
        if !fingerprint {
            let id = file_id::get_file_id(path).ok()?;
            let stream = StreamId(format!("{}{}", self.prefix, format_file_id(id)));
            return Some((stream, None));
        }
        let mut file = open_file(path, self.config.links).ok()?;
        let head = read_head(&mut file, FINGERPRINT_BYTES).ok()?;
        if head.len() < FINGERPRINT_BYTES {
            tracing::trace!(path = %path.display(), "file shorter than its fingerprint; waiting for it to grow");
            return None;
        }
        let stream = StreamId(format!("{}fp-{}", self.prefix, derive_id(&[&head])));
        Some((stream, Some(file)))
    }

    fn track(
        &mut self,
        stream: StreamId,
        path: PathBuf,
        file: Option<File>,
        first_scan: bool,
    ) -> Result<(), Closed> {
        let opened = file.map_or_else(|| open_file(&path, self.config.links), Ok);
        let mut file = match opened {
            Ok(file) => file,
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "cannot open file; will retry");
                return Ok(());
            }
        };
        let Ok(meta) = file.metadata() else {
            return Ok(());
        };
        let size = meta.len();
        let stored = self.ctx.cursors.get(&stream).and_then(decode_offset);
        if stored.is_none() && self.is_too_old(&meta) {
            return Ok(());
        }
        let Ok(head_bytes) = read_head(&mut file, FINGERPRINT_BYTES) else {
            return Ok(());
        };
        let (text, bom) = Text::settle(self.config.encoding, &head_bytes);
        let offset = match stored {
            Some(offset) if offset <= size => offset,
            Some(offset) => {
                tracing::warn!(path = %path.display(), offset, size, "file is shorter than its cursor; reading from the start");
                let gap = self.gap_record(
                    &stream,
                    &path.display().to_string(),
                    "shorter_than_cursor",
                    offset,
                );
                self.send(stream.clone(), Some(gap), bom)?;
                bom
            }
            None if first_scan && self.config.start == Start::Now => {
                align(size.max(bom), bom, text)
            }
            None => bom,
        };
        if file.seek(SeekFrom::Start(offset)).is_err() {
            return Ok(());
        }
        if stored.is_none() {
            self.send(stream.clone(), None, offset)?;
        }
        self.missing.remove(&stream);
        self.tracked.insert(
            stream,
            Tracked {
                path,
                file,
                text,
                head: Head::of(&head_bytes),
                read_at: offset,
                consumed: offset,
                partial: Vec::new(),
                skipping: false,
                idle_polls: 0,
            },
        );
        Ok(())
    }

    fn is_too_old(&self, meta: &fs::Metadata) -> bool {
        let Some(limit) = self.config.ignore_older else {
            return false;
        };
        meta.modified()
            .ok()
            .and_then(|modified| SystemTime::now().duration_since(modified).ok())
            .is_some_and(|age| age > limit)
    }

    /// Compares a tracked file's first bytes with what it had. A file rewritten in place,
    /// even one grown back past the read position, is read again from its start.
    fn check_head(&mut self, stream: &StreamId) -> Result<(), Closed> {
        let Some(tracked) = self.tracked.get_mut(stream) else {
            return Ok(());
        };
        let check = match head_check(tracked) {
            Ok(check) => check,
            Err(e) => {
                tracing::debug!(path = %tracked.path.display(), error = %e, "head check failed; will retry");
                return Ok(());
            }
        };
        if matches!(check, HeadCheck::Same) {
            return Ok(());
        }
        let path = tracked.path.display().to_string();
        let lost_after = tracked.consumed;
        tracing::warn!(%path, "file was rewritten; reading from the start");
        let gap = self.gap_record(stream, &path, "rewritten", lost_after);
        if stream.0.starts_with(&format!("{}fp-", self.prefix)) {
            // A rewritten file has a new fingerprint, so the scan finds it as a new stream.
            self.send(stream.clone(), Some(gap), lost_after)?;
            self.tracked.remove(stream);
            return Ok(());
        }
        let Some(tracked) = self.tracked.get_mut(stream) else {
            return Ok(());
        };
        if restart(tracked, self.config.encoding).is_ok() {
            let from = tracked.read_at;
            self.send(stream.clone(), Some(gap), from)?;
        }
        Ok(())
    }

    /// Drops the stored cursor of each file the scans have not found for `clean_removed`.
    fn clean_removed(&mut self) -> Result<(), Closed> {
        let now = Instant::now();
        let absent: HashSet<StreamId> = self
            .ctx
            .cursors
            .keys()
            .filter(|s| !self.seen.contains(*s) && !self.tracked.contains_key(*s))
            .cloned()
            .collect();
        self.missing.retain(|s, _| absent.contains(s));
        for stream in absent {
            let since = *self.missing.entry(stream.clone()).or_insert(now);
            if now.duration_since(since) >= self.config.clean_removed {
                tracing::info!(%stream, "file gone too long; dropping its position");
                self.ctx.cursors.remove(&stream);
                self.missing.remove(&stream);
                self.send_cursor(stream, None, Cursor::forget())?;
            }
        }
        Ok(())
    }

    /// Reads what a stream has grown by. Returns whether it grew.
    fn read_stream(&mut self, stream: &StreamId) -> Result<bool, Closed> {
        let Some(tracked) = self.tracked.get_mut(stream) else {
            return Ok(false);
        };
        let size = tracked.file.metadata().map_or(tracked.read_at, |m| m.len());
        let mut truncated_after = None;
        if size < tracked.read_at {
            tracing::warn!(path = %tracked.path.display(), "file was truncated; reading from the start");
            truncated_after = Some(tracked.consumed);
            if restart(tracked, self.config.encoding).is_err() {
                return Ok(false);
            }
        }

        let mut chunk = Vec::new();
        if let Err(e) = (&mut tracked.file).take(1 << 20).read_to_end(&mut chunk) {
            tracing::warn!(path = %tracked.path.display(), error = %e, "read failed; will retry");
            return Ok(false);
        }
        let before = tracked.consumed;
        if chunk.is_empty() && truncated_after.is_none() {
            return Ok(false);
        }
        tracked.read_at += chunk.len() as u64;
        tracked.partial.extend_from_slice(&chunk);

        let lines = take_lines(tracked, self.config.max_line_bytes);
        let path = tracked.path.display().to_string();
        let text = tracked.text;
        let consumed = tracked.consumed;
        if let Some(offset) = truncated_after {
            let gap = self.gap_record(stream, &path, "truncated", offset);
            self.send(stream.clone(), Some(gap), before)?;
        }
        let mut sent_up_to = before;
        for line in lines {
            if let Some(record) = self.build_record(stream, &path, text, &line) {
                self.send(stream.clone(), Some(record), line.end)?;
                sent_up_to = line.end;
            }
        }
        // Lines the patterns dropped still move the cursor, or a restart rereads them.
        if consumed > sent_up_to {
            self.send(stream.clone(), None, consumed)?;
        }
        Ok(true)
    }

    /// A record saying lines may have been lost from a stream after `offset`.
    fn gap_record(&self, stream: &StreamId, path: &str, reason: &str, offset: u64) -> Record {
        let now = OffsetDateTime::now_utc();
        let nanos = now.unix_timestamp_nanos().to_le_bytes();
        Record {
            id: derive_id(&[
                self.config.host.name.as_bytes(),
                stream.0.as_bytes(),
                b"gap",
                &nanos,
            ]),
            time: Some(now),
            collected: now,
            host: self.config.host.clone(),
            agent: self.config.agent.clone(),
            source: SourceInfo {
                kind: "file".into(),
                name: self.config.name.clone(),
            },
            labels: Labels::default(),
            event: serde_json::json!({
                "message": format!("possible gap in {path}: {reason}"),
                "gap": true,
                "reason": reason,
                "path": path,
                "lost_after_offset": offset,
            }),
        }
    }

    fn build_record(
        &self,
        stream: &StreamId,
        path: &str,
        text: Text,
        line: &Line,
    ) -> Option<Record> {
        let message = text.decode(&line.bytes);
        if self.config.exclude.iter().any(|re| re.is_match(&message)) {
            return None;
        }
        if !self.config.include.is_empty()
            && !self.config.include.iter().any(|re| re.is_match(&message))
        {
            return None;
        }
        let mut event =
            serde_json::json!({ "message": message, "path": path, "offset": line.start });
        if line.truncated {
            event["truncated"] = serde_json::Value::Bool(true);
        }
        let start = line.start.to_le_bytes();
        Some(Record {
            id: derive_id(&[
                self.config.host.name.as_bytes(),
                stream.0.as_bytes(),
                &start,
            ]),
            time: None,
            collected: OffsetDateTime::now_utc(),
            host: self.config.host.clone(),
            agent: self.config.agent.clone(),
            source: SourceInfo {
                kind: "file".into(),
                name: self.config.name.clone(),
            },
            labels: Labels::default(),
            event,
        })
    }

    fn send(&self, stream: StreamId, record: Option<Record>, offset: u64) -> Result<(), Closed> {
        self.send_cursor(stream, record, offset_cursor(offset))
    }

    fn send_cursor(
        &self,
        stream: StreamId,
        record: Option<Record>,
        cursor: Cursor,
    ) -> Result<(), Closed> {
        let envelope = Envelope {
            stream,
            record,
            cursor,
            start_no: self.ctx.start_no,
        };
        self.ctx.out.blocking_send(envelope).map_err(|_| Closed)
    }
}

struct Line {
    start: u64,
    end: u64,
    bytes: Vec<u8>,
    truncated: bool,
}

/// Splits complete lines off `tracked.partial` and advances `consumed` past them.
fn take_lines(tracked: &mut Tracked, max_line_bytes: usize) -> Vec<Line> {
    let text = tracked.text;
    let unit = text.unit();
    let limit = (max_line_bytes / unit).max(1) * unit;
    let mut lines = Vec::new();
    while let Some(newline) = text.find_newline(&tracked.partial) {
        let start = tracked.consumed;
        let end = start + (newline + unit) as u64;
        let mut bytes: Vec<u8> = tracked.partial.drain(..newline + unit).collect();
        bytes.truncate(newline);
        text.strip_carriage_return(&mut bytes);
        tracked.consumed = end;
        if tracked.skipping {
            tracked.skipping = false;
            continue;
        }
        let truncated = bytes.len() > limit;
        bytes.truncate(limit);
        lines.push(Line {
            start,
            end,
            bytes,
            truncated,
        });
    }
    if tracked.partial.len() > limit && !tracked.skipping {
        let start = tracked.consumed;
        let bytes = tracked.partial[..limit].to_vec();
        lines.push(Line {
            start,
            end: start,
            bytes,
            truncated: true,
        });
        tracked.skipping = true;
    }
    if tracked.skipping {
        let whole = tracked.partial.len() / unit * unit;
        tracked.consumed += whole as u64;
        tracked.partial.drain(..whole);
    }
    lines
}

/// Opens a file for reading. With [`Links::Skip`] a symbolic link as the file is refused
/// at the open itself, so a swap between the listing and the open is caught too.
fn open_file(path: &Path, links: Links) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    if links == Links::Skip {
        no_follow(&mut options);
    }
    let file = options.open(path)?;
    if links == Links::Skip && file.metadata()?.file_type().is_symlink() {
        return Err(io::Error::other(
            "a symbolic link, and links are not followed",
        ));
    }
    Ok(file)
}

#[cfg(unix)]
fn no_follow(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.custom_flags(libc::O_NOFOLLOW);
}

#[cfg(windows)]
fn no_follow(options: &mut OpenOptions) {
    use std::os::windows::fs::OpenOptionsExt;
    /// Win32 `FILE_FLAG_OPEN_REPARSE_POINT`: open a link itself, not its target.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
}

#[cfg(not(any(unix, windows)))]
const fn no_follow(_options: &mut OpenOptions) {}

/// Up to `max` bytes from the start of `file`, leaving its position where it was.
fn read_head(file: &mut File, max: usize) -> io::Result<Vec<u8>> {
    let position = file.stream_position()?;
    file.seek(SeekFrom::Start(0))?;
    let mut head = Vec::with_capacity(max);
    let read = (&mut *file).take(max as u64).read_to_end(&mut head);
    file.seek(SeekFrom::Start(position))?;
    read?;
    Ok(head)
}

fn head_check(tracked: &mut Tracked) -> io::Result<HeadCheck> {
    let size = tracked.file.metadata()?.len();
    if size < tracked.head.len as u64 {
        return Ok(HeadCheck::Rewritten);
    }
    let head = read_head(&mut tracked.file, FINGERPRINT_BYTES)?;
    if head.len() < tracked.head.len || Head::of(&head[..tracked.head.len]) != tracked.head {
        return Ok(HeadCheck::Rewritten);
    }
    tracked.head = Head::of(&head);
    Ok(HeadCheck::Same)
}

/// Starts a tracked file over from its first line, its encoding read again.
fn restart(tracked: &mut Tracked, encoding: Encoding) -> io::Result<()> {
    let head = read_head(&mut tracked.file, FINGERPRINT_BYTES)?;
    let (text, bom) = Text::settle(encoding, &head);
    tracked.file.seek(SeekFrom::Start(bom))?;
    tracked.text = text;
    tracked.head = Head::of(&head);
    tracked.read_at = bom;
    tracked.consumed = bom;
    tracked.partial.clear();
    tracked.skipping = false;
    Ok(())
}

/// `offset` moved down to a character boundary.
const fn align(offset: u64, bom: u64, text: Text) -> u64 {
    let unit = text.unit() as u64;
    bom + (offset - bom) / unit * unit
}

/// The part of a glob pattern before its first wildcard: links there were chosen by
/// whoever wrote the config.
fn fixed_prefix(pattern: &str) -> PathBuf {
    let mut fixed = PathBuf::new();
    for component in Path::new(pattern).components() {
        if let Component::Normal(part) = component
            && part.to_string_lossy().contains(['*', '?', '['])
        {
            break;
        }
        fixed.push(component);
    }
    fixed
}

/// Whether `path` is a regular file with no symbolic link between `fixed` and itself.
fn is_plain_file_below(path: &Path, fixed: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        if meta.file_type().is_symlink() {
            tracing::debug!(path = %path.display(), "skipping a symbolic link");
        }
        return false;
    }
    for dir in path.ancestors().skip(1) {
        if dir == fixed || !dir.starts_with(fixed) {
            break;
        }
        if fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink()) {
            tracing::debug!(path = %path.display(), link = %dir.display(), "skipping a file reached through a symbolic link");
            return false;
        }
    }
    true
}

/// Mount points of network file systems, where file ids are not stable.
struct NetworkMounts(Vec<PathBuf>);

impl NetworkMounts {
    fn covers(&self, path: &Path) -> bool {
        if self.0.is_empty() {
            return false;
        }
        let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        self.0.iter().any(|mount| path.starts_with(mount))
    }
}

#[cfg(target_os = "linux")]
fn network_mounts() -> NetworkMounts {
    const NETWORK: &[&str] = &[
        "nfs",
        "nfs4",
        "cifs",
        "smb3",
        "smbfs",
        "9p",
        "ceph",
        "glusterfs",
        "fuse.sshfs",
    ];
    let Ok(text) = fs::read_to_string("/proc/self/mountinfo") else {
        return NetworkMounts(Vec::new());
    };
    let mounts: Vec<PathBuf> = text
        .lines()
        .filter_map(|line| {
            let (left, right) = line.split_once(" - ")?;
            let fs_type = right.split(' ').next()?;
            let mount_point = left.split(' ').nth(4)?;
            NETWORK
                .contains(&fs_type)
                .then(|| PathBuf::from(unescape_mountinfo(mount_point)))
        })
        .collect();
    NetworkMounts(mounts)
}

#[cfg(not(target_os = "linux"))]
const fn network_mounts() -> NetworkMounts {
    NetworkMounts(Vec::new())
}

/// mountinfo writes a space, tab, newline or backslash in a path as a three-digit octal escape.
#[cfg(target_os = "linux")]
fn unescape_mountinfo(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let octal = bytes.get(i + 1..i + 4).and_then(|digits| {
            std::str::from_utf8(digits)
                .ok()
                .and_then(|d| u8::from_str_radix(d, 8).ok())
        });
        match (bytes[i], octal) {
            (b'\\', Some(byte)) => {
                out.push(byte);
                i += 4;
            }
            (byte, _) => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn offset_cursor(offset: u64) -> Cursor {
    Cursor(Bytes::copy_from_slice(&offset.to_le_bytes()))
}

fn decode_offset(cursor: &Cursor) -> Option<u64> {
    Some(u64::from_le_bytes(cursor.0.as_ref().try_into().ok()?))
}

fn format_file_id(id: FileId) -> String {
    match id {
        FileId::Inode {
            device_id,
            inode_number,
        } => format!("{device_id}-{inode_number}"),
        FileId::LowRes {
            volume_serial_number,
            file_index,
        } => format!("{volume_serial_number}-{file_index}"),
        FileId::HighRes {
            volume_serial_number,
            file_id,
        } => format!("{volume_serial_number}-{file_id}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_byte_order_mark_picks_the_encoding_and_is_skipped() {
        let cases: &[(Encoding, &[u8], Text, u64)] = &[
            (Encoding::Auto, b"\xEF\xBB\xBFab", Text::Utf8, 3),
            (Encoding::Auto, b"\xFF\xFEa\0", Text::Utf16Le, 2),
            (Encoding::Auto, b"\xFE\xFF\0a", Text::Utf16Be, 2),
            (Encoding::Auto, b"plain", Text::Utf8, 0),
            (Encoding::Auto, b"", Text::Utf8, 0),
            (Encoding::Utf16Le, b"a\0b\0", Text::Utf16Le, 0),
            (Encoding::Utf16Le, b"\xFF\xFEa\0", Text::Utf16Le, 2),
            (Encoding::Utf8, b"\xFF\xFEa\0", Text::Utf8, 0),
        ];
        for (encoding, head, text, bom) in cases {
            assert_eq!(
                Text::settle(*encoding, head),
                (*text, *bom),
                "{encoding:?} {head:?}"
            );
        }
    }

    #[test]
    fn utf16_newlines_are_found_only_on_character_boundaries() {
        // U+0A00 is 0x00 0x0A in little-endian, so a byte search would split it.
        let le: Vec<u8> = "\u{0a00}x\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(Text::Utf16Le.find_newline(&le), Some(4));
        let be: Vec<u8> = "\u{0a00}x\n"
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        assert_eq!(Text::Utf16Be.find_newline(&be), Some(4));
        assert_eq!(Text::Utf16Le.find_newline(b"a\0b"), None);
        assert_eq!(Text::Utf16Le.decode(&le[..4]), "\u{0a00}x");
    }

    #[test]
    fn the_fixed_prefix_stops_at_the_first_wildcard() {
        let cases = [
            ("/var/log/*.log", "/var/log"),
            ("/var/log/**/app?.log", "/var/log"),
            ("/srv/a[bc]/x.log", "/srv"),
            ("/var/log/syslog", "/var/log/syslog"),
        ];
        for (pattern, fixed) in cases {
            assert_eq!(fixed_prefix(pattern), PathBuf::from(fixed), "{pattern}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mountinfo_escapes_are_decoded() {
        assert_eq!(unescape_mountinfo(r"/mnt/my\040share"), "/mnt/my share");
        assert_eq!(unescape_mountinfo(r"/mnt/a\134b"), r"/mnt/a\b");
        assert_eq!(unescape_mountinfo(r"/mnt/odd\04"), r"/mnt/odd\04");
    }
}
