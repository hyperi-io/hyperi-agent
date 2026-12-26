// Project:   hyperi-agent
// File:      crates/agent-linux/src/quiet.rs
// Purpose:   Source that reads the journal while a log file it stands in for goes unwritten
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Source that reads the journal while a log file it stands in for goes unwritten.
//!
//! A syslog daemon can be removed, or stop writing, while the agent runs. The file it wrote then
//! stays as it is, and its entries are in the journal alone. While the file is written this source
//! sends nothing and keeps a position in the journal just behind the file's last line. Once the
//! file goes quiet it reads on from there.
//!
//! What has been read is stored in a stream of its own, which exists only while the journal
//! stands in. A restart or a level change then goes on with the reading, whatever the file does
//! meanwhile.

use std::io;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

use agent_core::cursor::{Cursor, StreamId};
use agent_core::source::{Envelope, Source, SourceCtx, SourceError};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::sleep;

use crate::journald::{JournaldSource, behind};

/// How far behind the file's last line the position stays, as a daemon that stops can leave out
/// entries the journal already had. What is read again was sent from the file.
const OVERLAP: Duration = Duration::from_mins(1);

/// How far the file's last line moves on before the position follows it.
const FOLLOW_EVERY: Duration = Duration::from_hours(1);

/// The file stood in for, and when it counts as unwritten.
#[derive(Debug, Clone)]
pub struct Quiet {
    /// The log file.
    pub file: PathBuf,
    /// How long it goes unwritten before the journal is read in its place.
    pub after: Duration,
    /// How often the file is looked at.
    pub check: Duration,
}

/// The file as the looks so far have found it.
#[derive(Debug, Default)]
struct Seen {
    /// Its last line, once a look has found one.
    line: Option<SystemTime>,
    /// When it was last written or, with no line seen, when it was made or missed.
    written: Option<SystemTime>,
    /// The first of the looks that have failed since one last worked.
    failing: Option<SystemTime>,
}

impl Seen {
    /// Takes in a look, the file's modified time and size, and says whether nothing has written it
    /// for `after`. An empty file is a rotation's and a missing one was deleted: neither is a line.
    /// Looks that fail for as long say so too, as the file's own reader can't read it either.
    fn look(&mut self, found: Look, now: SystemTime, after: Duration) -> bool {
        if !matches!(found, Look::Failed) {
            self.failing = None;
        }
        match found {
            Look::File(at, 1..) => {
                self.line = Some(at);
                self.written = Some(at);
            }
            Look::File(at, 0) => _ = self.written.get_or_insert(at),
            Look::Missing => _ = self.written.get_or_insert(now),
            Look::Failed => _ = self.failing.get_or_insert(now),
        }
        [self.failing, self.written]
            .into_iter()
            .flatten()
            .filter_map(|at| now.duration_since(at).ok())
            .any(|age| age > after)
    }
}

/// What one look at the file found.
#[derive(Debug, Clone, Copy)]
enum Look {
    /// Its modified time and size.
    File(SystemTime, u64),
    /// No such file.
    Missing,
    /// The look itself failed, which says nothing about the file.
    Failed,
}

/// Looks at the file off the runtime, as a mount that hangs holds the call.
async fn look(file: PathBuf) -> Look {
    let found = tokio::task::spawn_blocking(move || {
        let meta = std::fs::metadata(file)?;
        io::Result::Ok(Look::File(meta.modified()?, meta.len()))
    });
    match found.await {
        Ok(Ok(found)) => found,
        Ok(Err(e)) if e.kind() == io::ErrorKind::NotFound => Look::Missing,
        _ => Look::Failed,
    }
}

/// What the first look at the file found.
#[derive(Debug, Clone, Copy)]
struct FirstLook {
    at: SystemTime,
    was_quiet: bool,
}

/// Reads the journal while [`Quiet::file`] goes unwritten.
pub struct QuietSource {
    journal: JournaldSource,
    /// Holds the position behind the file. The journal's own stream holds what has been read.
    behind: StreamId,
    quiet: Quiet,
    /// Kept over restarts, so a journal that couldn't be read then is still read from there.
    first: Arc<OnceLock<FirstLook>>,
}

impl QuietSource {
    /// `journal`, read in place of the file in `quiet`.
    #[must_use]
    pub fn new(journal: JournaldSource, quiet: Quiet) -> Self {
        let behind = behind(journal.stream());
        Self {
            journal,
            behind,
            quiet,
            first: Arc::default(),
        }
    }
}

impl Source for QuietSource {
    fn name(&self) -> &str {
        self.journal.name()
    }

    fn owns(&self, stream: &StreamId) -> bool {
        *stream == self.behind || self.journal.owns(stream)
    }

    fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
        let run = Run {
            journal: self.journal.clone(),
            behind: self.behind.clone(),
            quiet: self.quiet.clone(),
            first: Arc::clone(&self.first),
            seen: Seen::default(),
            followed: None,
            waited_from: None,
            ctx,
        };
        tokio::spawn(run.run())
    }
}

/// The pipeline has gone or the source is to stop.
struct Stopped;

struct Run {
    journal: JournaldSource,
    behind: StreamId,
    quiet: Quiet,
    first: Arc<OnceLock<FirstLook>>,
    seen: Seen,
    /// The file's last line when the position behind it was last moved.
    followed: Option<SystemTime>,
    /// The time that position was taken for while no look had found a line.
    waited_from: Option<SystemTime>,
    ctx: SourceCtx,
}

impl Run {
    async fn run(mut self) -> Result<(), SourceError> {
        let stop = self.ctx.shutdown.clone();
        loop {
            let Some(is_quiet) = stop.run_until_cancelled(self.look()).await else {
                return Ok(());
            };
            let reading = self.journal.stream().clone();
            if self.ctx.cursors.contains_key(&reading) {
                if self.stand_in(is_quiet).await?.is_err() {
                    return Ok(());
                }
                continue;
            }
            let Some(placed) = stop.run_until_cancelled(self.follow(is_quiet)).await else {
                return Ok(());
            };
            let behind = self.ctx.cursors.get(&self.behind).cloned();
            match placed {
                Ok(Ok(())) => {}
                Ok(Err(Stopped)) => return Ok(()),
                Err(e) if is_quiet && behind.is_none() => return Err(e),
                // A host with no journalctl still has its log file.
                Err(e) => {
                    tracing::debug!(source = self.journal.name(), error = %e, "the journal can't be read; it is only needed once the log file goes quiet");
                }
            }
            if self.ctx.cursors.contains_key(&reading) {
                continue;
            }
            if let Some(from) = behind.filter(|_| is_quiet) {
                // From here the journal stands in, and a restart knows it by this stream.
                if self.place(reading, from).await.is_err() {
                    return Ok(());
                }
                continue;
            }
            let waited = stop.run_until_cancelled(sleep(self.quiet.check)).await;
            if waited.is_none() {
                return Ok(());
            }
        }
    }

    /// Looks at the file, and says whether nothing has written it for [`Quiet::after`].
    async fn look(&mut self) -> bool {
        let found = look(self.quiet.file.clone()).await;
        let at = SystemTime::now();
        let was_quiet = self.seen.look(found, at, self.quiet.after);
        self.first.get_or_init(|| FirstLook { at, was_quiet });
        was_quiet
    }

    /// Moves the position behind the file's last line, once that line is an hour newer or the
    /// last there will be. A file already quiet at the first look can be years old, so with no
    /// position stored the journal is read from that look.
    async fn follow(&mut self, is_quiet: bool) -> Result<Result<(), Stopped>, SourceError> {
        let placed = self.ctx.cursors.contains_key(&self.behind);
        let first = self.first.get().copied().filter(|_| !placed);
        if let Some(first) = first.filter(|first| first.was_quiet) {
            let cursor = self.journal.position_at(first.at).await?;
            // Stored alone, the position behind the file would move to the file's old line.
            let reading = self.journal.stream().clone();
            if self.place(reading, cursor.clone()).await.is_err() {
                return Ok(Err(Stopped));
            }
            return Ok(self.place(self.behind.clone(), cursor).await);
        }
        let line = self.seen.line.filter(|line| {
            // A file first seen after looks that failed can be as old as one at the first look.
            let age = self.waited_from.map(|from| from.duration_since(*line));
            let history = age.is_some_and(|age| age.is_ok_and(|age| age > self.quiet.after));
            let moved = |was| *line > was + FOLLOW_EVERY || (is_quiet && *line != was);
            !history && self.followed.is_none_or(moved)
        });
        let behind_line = line.and_then(|line| line.checked_sub(OVERLAP));
        let Some(at) = behind_line.or_else(|| first.map(|first| first.at)) else {
            return Ok(Ok(()));
        };
        let cursor = self.journal.position_at(at).await?;
        self.followed = line.or(self.followed);
        self.waited_from = line.is_none().then_some(at);
        Ok(self.place(self.behind.clone(), cursor).await)
    }

    /// Stores `cursor` as the position of `stream`.
    async fn place(&mut self, stream: StreamId, cursor: Cursor) -> Result<(), Stopped> {
        if cursor.is_forget() {
            self.ctx.cursors.remove(&stream);
        } else {
            self.ctx.cursors.insert(stream.clone(), cursor.clone());
        }
        let marker = Envelope {
            stream,
            record: None,
            cursor,
            start_no: self.ctx.start_no,
        };
        self.ctx.out.send(marker).await.map_err(|_| Stopped)
    }

    /// Reads the journal from the stored position until the file is written again and an entry as
    /// new as that has been sent. Everything after it is in the file.
    async fn stand_in(&mut self, is_quiet: bool) -> Result<Result<(), Stopped>, SourceError> {
        let file = self.quiet.file.clone();
        if is_quiet {
            tracing::warn!(source = self.journal.name(), file = %file.display(), "nothing writes the log file any more; reading its entries from the journal");
        }
        let reading = self.journal.stream().clone();
        // An empty file is a rotation's, so only a line says that something writes it again.
        let mut back = self.seen.line.filter(|_| !is_quiet);
        let stop = self.ctx.shutdown.child_token();
        // The reader stops with this future, whichever way it ends.
        let _stop_on_drop = stop.clone().drop_guard();
        // One of its own, as the reader has to be followed. It is emptied before it is dropped, so
        // no record is left in the count of those queued.
        let (out, mut entries) = mpsc::channel::<Envelope>(1);
        let reader = self.journal.spawn(SourceCtx {
            cursors: self.ctx.cursors.clone(),
            stored: self.ctx.stored.clone(),
            out,
            shutdown: stop.clone(),
            start_no: self.ctx.start_no,
            registry: Arc::clone(&self.ctx.registry),
        });
        let next_look = |file: PathBuf, check| {
            Box::pin(async move {
                sleep(check).await;
                look(file).await
            })
        };
        let mut found = next_look(file.clone(), self.quiet.check);
        loop {
            tokio::select! {
                entry = entries.recv() => {
                    let Some(entry) = entry else { break };
                    // A gap can have the time it was found, ahead of entries still to be read.
                    let logged = entry.record.as_ref().filter(|r| r.event["gap"] != true);
                    let at = logged.and_then(|record| record.time);
                    if back.zip(at).is_some_and(|(back, at)| SystemTime::from(at) >= back) {
                        stop.cancel();
                    }
                    self.ctx.cursors.insert(entry.stream.clone(), entry.cursor.clone());
                    if self.ctx.out.send(entry).await.is_err() {
                        return Ok(Err(Stopped));
                    }
                }
                look = &mut found => {
                    let is_quiet = self.seen.look(look, SystemTime::now(), self.quiet.after);
                    back = if is_quiet { None } else { back.or(self.seen.line) };
                    found = next_look(file.clone(), self.quiet.check);
                }
            }
        }
        reader.await.unwrap_or_else(|e| {
            Err(SourceError {
                source_name: self.journal.name().to_owned(),
                message: format!("ended abnormally: {e}"),
            })
        })?;
        if !stop.is_cancelled() || self.ctx.shutdown.is_cancelled() {
            return Ok(Err(Stopped));
        }
        tracing::info!(source = self.journal.name(), file = %file.display(), "the log file is written again; the journal is left");
        self.followed = self.seen.line;
        if let Some(read) = self.ctx.cursors.get(&reading).cloned()
            && self.place(self.behind.clone(), read).await.is_err()
        {
            return Ok(Err(Stopped));
        }
        Ok(self.place(reading, Cursor::forget()).await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_quiet_a_day_after_its_last_line_and_a_rotation_or_a_deletion_is_no_line() {
        let day = Duration::from_hours(24);
        let start = SystemTime::UNIX_EPOCH + Duration::from_hours(500_000);
        let hour = |n: u64| start + Duration::from_hours(n);
        // (the hour, the file's last write and size, whether it is quiet, its last line)
        let looks = [
            (1, Some((1, 90)), false, Some(1)),
            (20, Some((1, 90)), false, Some(1)),
            (21, Some((21, 0)), false, Some(1)),
            (24, Some((21, 0)), false, Some(1)),
            (26, Some((21, 0)), true, Some(1)),
            (27, None, true, Some(1)),
            (28, Some((28, 0)), true, Some(1)),
            (29, Some((29, 40)), false, Some(29)),
            (54, Some((29, 40)), true, Some(29)),
        ];
        let mut seen = Seen::default();
        for (at, file, quiet, line) in looks {
            let found = file.map_or(Look::Missing, |(written, len)| {
                Look::File(hour(written), len)
            });
            assert_eq!(seen.look(found, hour(at), day), quiet, "hour {at}");
            assert_eq!(seen.line, line.map(hour), "hour {at}");
        }

        // One look that fails is no deletion. Looks that fail for a day are a file nobody reads.
        let mut seen = Seen::default();
        assert!(!seen.look(Look::Failed, hour(1), day));
        assert!(!seen.look(Look::Failed, hour(24), day));
        assert!(seen.look(Look::Failed, hour(26), day));
        assert!(!seen.look(Look::File(hour(26), 9), hour(27), day));
        assert!(!seen.look(Look::Failed, hour(28), day));

        // With no line seen, as after a restart, the day runs from the rotation or the first look.
        for first in [Look::File(hour(3), 0), Look::Missing] {
            let mut seen = Seen::default();
            assert!(!seen.look(first, hour(3), day));
            assert!(!seen.look(first, hour(26), day));
            assert!(seen.look(first, hour(28), day));
            assert_eq!(seen.line, None);
        }
    }
}
