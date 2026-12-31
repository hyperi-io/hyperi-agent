// Project:   hyperi-agent
// File:      crates/agent-core/src/file_tail/bench.rs
// Purpose:   The file tail, one read at a time, for the instr bench
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Drives a file tail over one file without its thread or its poll.

use std::io::{Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::{
    DEFAULT_MAX_WAIT_MS, Encoding, FileTailConfig, Format, Growth, Identity, Links, Start, Tail,
    TailWindow, Tracked, take_lines,
};
use crate::cursor::StreamId;
use crate::record::{AgentInfo, Host, Record};
use crate::source::{Envelope, SourceCtx};

/// The default `max_line_bytes` of a file source.
const MAX_LINE_BYTES: usize = 1 << 20;

/// A file source tracking one file, read again from its first byte on every call.
pub struct OneFile {
    tail: Tail,
    stream: StreamId,
    sent: mpsc::Receiver<Envelope>,
}

impl OneFile {
    /// Tracks `path`, whose reads send at most `lines` records.
    ///
    /// # Errors
    ///
    /// Why the file is not tracked.
    pub fn new(path: &Path, host: Host, agent: AgentInfo, lines: usize) -> Result<Self, String> {
        let config = FileTailConfig {
            name: "logs".into(),
            paths: vec![path.display().to_string()],
            include: Vec::new(),
            exclude: Vec::new(),
            poll: Duration::from_secs(1),
            scan: Duration::from_secs(1),
            start: Start::Oldest,
            max_line_bytes: MAX_LINE_BYTES,
            multiline: None,
            piece_wait: Duration::from_millis(DEFAULT_MAX_WAIT_MS),
            facts: None,
            format: Format::Plain,
            release_after_idle_polls: u32::MAX,
            close_after_idle_polls: u32::MAX,
            // A bundle can hold its fixtures through a link.
            links: Links::Follow,
            max_events_per_sec: None,
            owners: Vec::new(),
            ignore_older: None,
            clean_removed: Duration::from_secs(3600),
            encoding: Encoding::Auto,
            identity: Identity::Native,
            dataset: crate::tags::sources().custom_file,
            host,
            agent,
        };
        // The scan sends the file's start and the listing beside the records.
        let (out, mut sent) = mpsc::channel(lines + 8);
        let ctx = SourceCtx {
            cursors: crate::cursor::Cursors::default(),
            stored: crate::cursor::StoredCursors::default(),
            out,
            shutdown: CancellationToken::new(),
            start_no: 1,
            registry: Arc::default(),
        };
        let mut tail = Tail::new(Arc::new(config), "file:logs:".to_owned(), ctx);
        tail.scan().map_err(|_| "the scan found no pipeline")?;
        while sent.try_recv().is_ok() {}
        let stream = tail
            .tracked
            .keys()
            .next()
            .cloned()
            .ok_or_else(|| format!("{} is not tracked", path.display()))?;
        Ok(Self { tail, stream, sent })
    }

    /// Puts the file back at its first byte, with nothing held from the last read.
    fn rewind(&mut self) -> Option<&mut Tracked> {
        let tracked = self.tail.tracked.get_mut(&self.stream)?;
        tracked.file.seek(SeekFrom::Start(0)).ok()?;
        tracked.read_at = 0;
        tracked.consumed = 0;
        tracked.partial.clear();
        tracked.skipping = false;
        tracked.tail_window.replace(TailWindow::default());
        Some(tracked)
    }

    /// Splits `chunk` into lines, as a read does with the bytes it took.
    pub fn split(&mut self, chunk: &[u8], mut each: impl FnMut(&[u8])) {
        let Some(tracked) = self.rewind() else {
            return;
        };
        tracked.partial.extend_from_slice(chunk);
        for line in take_lines(tracked, MAX_LINE_BYTES) {
            each(&line.bytes);
        }
    }

    /// Reads the file as one poll does, through to the envelopes the pipeline takes.
    pub fn read(&mut self, mut each: impl FnMut(&Record)) {
        if self.rewind().is_none() {
            return;
        }
        if !matches!(self.tail.read_stream(&self.stream), Ok(Growth::Grew)) {
            return;
        }
        while let Ok(envelope) = self.sent.try_recv() {
            if let Some(record) = &envelope.record {
                each(record);
            }
        }
    }
}
