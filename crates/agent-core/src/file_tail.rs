// Project:   hyperi-agent
// File:      crates/agent-core/src/file_tail.rs
// Purpose:   Source that tails files matched by glob patterns
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Source that tails files matched by glob patterns.
//!
//! Each file is a stream named by its file identity (device and inode, or volume and file
//! index on Windows), so a renamed file keeps its position. The cursor is the byte offset
//! just past the last complete line handed to the pipeline.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use file_id::FileId;
use regex::Regex;
use time::OffsetDateTime;
use tokio::runtime::Handle;
use tokio::task::JoinHandle;

use crate::cursor::{Cursor, StreamId};
use crate::record::{AgentInfo, Host, Record, SourceInfo, derive_id};
use crate::source::{Envelope, Source, SourceCtx, SourceError};

/// Where a file with no stored cursor starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// At its current end.
    Now,
    /// At its first byte.
    Oldest,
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
    /// How often files are listed and read.
    pub poll: Duration,
    /// Where a file with no stored cursor starts.
    pub start: Start,
    /// A longer line is cut to this many bytes and marked `truncated`.
    pub max_line_bytes: usize,
    /// Polls with no growth after which a file that left the glob is let go.
    pub release_after_idle_polls: u32,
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

struct Tracked {
    path: PathBuf,
    file: File,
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

struct Tail {
    config: Arc<FileTailConfig>,
    prefix: String,
    ctx: SourceCtx,
    tracked: HashMap<StreamId, Tracked>,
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
        }
    }

    /// Polls until shutdown or until the pipeline closes.
    fn run(mut self, handle: &Handle) {
        while !self.ctx.shutdown.is_cancelled() {
            if self.poll().is_err() {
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

    fn poll(&mut self) -> Result<(), Closed> {
        let mut seen = HashSet::new();
        for path in self.discover() {
            let Ok(id) = file_id::get_file_id(&path) else {
                continue;
            };
            let stream = StreamId(format!("{}{}", self.prefix, format_file_id(id)));
            seen.insert(stream.clone());
            if let Some(tracked) = self.tracked.get_mut(&stream) {
                tracked.path = path;
            } else {
                self.track(stream, path)?;
            }
        }

        let streams: Vec<StreamId> = self.tracked.keys().cloned().collect();
        for stream in streams {
            let grew = self.read_stream(&stream)?;
            let Some(tracked) = self.tracked.get_mut(&stream) else {
                continue;
            };
            tracked.idle_polls = if grew { 0 } else { tracked.idle_polls + 1 };
            if !seen.contains(&stream) && tracked.idle_polls >= self.config.release_after_idle_polls
            {
                tracing::debug!(path = %tracked.path.display(), "file left the glob and went quiet; releasing it");
                self.tracked.remove(&stream);
            }
        }
        Ok(())
    }

    fn discover(&self) -> Vec<PathBuf> {
        let mut found = Vec::new();
        for pattern in &self.config.paths {
            match glob::glob(pattern) {
                Ok(paths) => found.extend(paths.filter_map(Result::ok).filter(|p| p.is_file())),
                Err(e) => tracing::error!(%pattern, error = %e, "bad glob pattern"),
            }
        }
        found
    }

    fn track(&mut self, stream: StreamId, path: PathBuf) -> Result<(), Closed> {
        let mut file = match File::open(&path) {
            Ok(file) => file,
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "cannot open file; will retry");
                return Ok(());
            }
        };
        let size = file.metadata().map_or(0, |m| m.len());
        let stored = self.ctx.cursors.get(&stream).and_then(decode_offset);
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
                self.send(stream.clone(), Some(gap), 0)?;
                0
            }
            None => match self.config.start {
                Start::Now => size,
                Start::Oldest => 0,
            },
        };
        if file.seek(SeekFrom::Start(offset)).is_err() {
            return Ok(());
        }
        if stored.is_none() {
            self.send(stream.clone(), None, offset)?;
        }
        self.tracked.insert(
            stream,
            Tracked {
                path,
                file,
                read_at: offset,
                consumed: offset,
                partial: Vec::new(),
                skipping: false,
                idle_polls: 0,
            },
        );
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
            if tracked.file.seek(SeekFrom::Start(0)).is_err() {
                return Ok(false);
            }
            tracked.read_at = 0;
            tracked.consumed = 0;
            tracked.partial.clear();
            tracked.skipping = false;
        }

        let mut chunk = Vec::new();
        if let Err(e) = (&mut tracked.file).take(1 << 20).read_to_end(&mut chunk) {
            tracing::warn!(path = %tracked.path.display(), error = %e, "read failed; will retry");
            return Ok(false);
        }
        if chunk.is_empty() {
            return Ok(false);
        }
        tracked.read_at += chunk.len() as u64;
        tracked.partial.extend_from_slice(&chunk);

        let before = tracked.consumed;
        let lines = take_lines(tracked, self.config.max_line_bytes);
        let path = tracked.path.display().to_string();
        let consumed = tracked.consumed;
        if let Some(offset) = truncated_after {
            let gap = self.gap_record(stream, &path, "truncated", offset);
            self.send(stream.clone(), Some(gap), before)?;
        }
        let mut sent_up_to = before;
        for line in lines {
            if let Some(record) = self.build_record(stream, &path, &line) {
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
            event: serde_json::json!({
                "message": format!("possible gap in {path}: {reason}"),
                "gap": true,
                "reason": reason,
                "path": path,
                "lost_after_offset": offset,
            }),
        }
    }

    fn build_record(&self, stream: &StreamId, path: &str, line: &Line) -> Option<Record> {
        let text = String::from_utf8_lossy(&line.bytes);
        if self.config.exclude.iter().any(|re| re.is_match(&text)) {
            return None;
        }
        if !self.config.include.is_empty()
            && !self.config.include.iter().any(|re| re.is_match(&text))
        {
            return None;
        }
        let mut event = serde_json::json!({ "message": text, "path": path, "offset": line.start });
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
            event,
        })
    }

    fn send(&self, stream: StreamId, record: Option<Record>, offset: u64) -> Result<(), Closed> {
        let envelope = Envelope {
            stream,
            record,
            cursor: Cursor(Bytes::copy_from_slice(&offset.to_le_bytes())),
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
    let mut lines = Vec::new();
    while let Some(newline) = tracked.partial.iter().position(|&b| b == b'\n') {
        let start = tracked.consumed;
        let end = start + newline as u64 + 1;
        let mut bytes: Vec<u8> = tracked.partial.drain(..=newline).collect();
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
        tracked.consumed = end;
        if tracked.skipping {
            tracked.skipping = false;
            continue;
        }
        let truncated = bytes.len() > max_line_bytes;
        bytes.truncate(max_line_bytes);
        lines.push(Line {
            start,
            end,
            bytes,
            truncated,
        });
    }
    if tracked.partial.len() > max_line_bytes && !tracked.skipping {
        let start = tracked.consumed;
        let bytes = tracked.partial[..max_line_bytes].to_vec();
        lines.push(Line {
            start,
            end: start,
            bytes,
            truncated: true,
        });
        tracked.skipping = true;
    }
    if tracked.skipping {
        tracked.consumed += tracked.partial.len() as u64;
        tracked.partial.clear();
    }
    lines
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
