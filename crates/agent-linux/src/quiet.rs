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
//! sends nothing and keeps its stored position in the journal just behind the file's last line, so
//! once the file goes quiet it reads on from there, after a restart or a level change too.

use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use agent_core::cursor::StreamId;
use agent_core::source::{Envelope, Source, SourceCtx, SourceError};
use tokio::task::JoinHandle;
use tokio::time::sleep;

use crate::journald::JournaldSource;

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
}

impl Seen {
    /// Takes in a look, the file's modified time and size, and says whether nothing has written it
    /// for `after`. An empty file is a rotation's and a missing one was deleted: neither is a line.
    fn look(&mut self, found: Option<(SystemTime, u64)>, now: SystemTime, after: Duration) -> bool {
        match found {
            Some((at, 1..)) => {
                self.line = Some(at);
                self.written = Some(at);
            }
            Some((at, 0)) => _ = self.written.get_or_insert(at),
            None => _ = self.written.get_or_insert(now),
        }
        self.written
            .and_then(|at| now.duration_since(at).ok())
            .is_some_and(|age| age > after)
    }
}

/// Looks at the file off the runtime, as a mount that hangs holds the call.
async fn look(file: PathBuf) -> Option<(SystemTime, u64)> {
    let found = tokio::task::spawn_blocking(move || {
        let meta = std::fs::metadata(file)?;
        io::Result::Ok((meta.modified()?, meta.len()))
    });
    found.await.ok()?.ok()
}

/// Reads the journal while [`Quiet::file`] goes unwritten.
pub struct QuietSource {
    journal: JournaldSource,
    quiet: Quiet,
}

impl QuietSource {
    /// `journal`, read in place of the file in `quiet`.
    #[must_use]
    pub const fn new(journal: JournaldSource, quiet: Quiet) -> Self {
        Self { journal, quiet }
    }
}

impl Source for QuietSource {
    fn name(&self) -> &str {
        self.journal.name()
    }

    fn owns(&self, stream: &StreamId) -> bool {
        self.journal.owns(stream)
    }

    fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
        let stop = ctx.shutdown.clone();
        let run = follow(self.journal.clone(), self.quiet.clone(), ctx);
        tokio::spawn(async move {
            tokio::select! {
                ended = run => ended,
                // The journal's reader stops by itself, and nothing else here has to finish.
                () = stop.cancelled() => Ok(()),
            }
        })
    }
}

async fn follow(
    journal: JournaldSource,
    quiet: Quiet,
    mut ctx: SourceCtx,
) -> Result<(), SourceError> {
    let stream = journal.stream().clone();
    let mut seen = Seen::default();
    let mut followed: Option<SystemTime> = None;
    loop {
        let found = look(quiet.file.clone()).await;
        let now = SystemTime::now();
        let is_quiet = seen.look(found, now, quiet.after);
        let placed = ctx.cursors.contains_key(&stream);
        let line = seen
            .line
            .filter(|line| !is_quiet && followed.is_none_or(|was| *line > was + FOLLOW_EVERY));
        let place = line
            .and_then(|line| line.checked_sub(OVERLAP))
            .or_else(|| (!placed).then_some(now));
        if let Some(at) = place {
            match journal.position_at(at).await {
                Ok(cursor) => {
                    followed = line.or(followed);
                    ctx.cursors.insert(stream.clone(), cursor.clone());
                    let marker = Envelope {
                        stream: stream.clone(),
                        record: None,
                        cursor,
                        start_no: ctx.start_no,
                    };
                    if ctx.out.send(marker).await.is_err() {
                        return Ok(());
                    }
                }
                Err(e) if is_quiet => return Err(e),
                // A host with no journalctl still has its log file.
                Err(e) => {
                    tracing::debug!(source = journal.name(), error = %e, "the journal can't be read; it is only needed once the log file goes quiet");
                }
            }
        }
        if is_quiet {
            stand_in(&journal, &quiet, &ctx, &mut seen).await?;
            followed = None;
        } else {
            sleep(quiet.check).await;
        }
    }
}

/// Reads the journal until the file has been written again for a whole [`Quiet::check`], in which
/// it catches up with what the file missed.
async fn stand_in(
    journal: &JournaldSource,
    quiet: &Quiet,
    ctx: &SourceCtx,
    seen: &mut Seen,
) -> Result<(), SourceError> {
    let file = quiet.file.display();
    tracing::warn!(source = journal.name(), %file, "nothing writes the log file any more; reading its entries from the journal");
    let stop = ctx.shutdown.child_token();
    // The reader stops with this future, whichever way it ends.
    let _stop_on_drop = stop.clone().drop_guard();
    let mut reader = journal.spawn(SourceCtx {
        cursors: ctx.cursors.clone(),
        stored: ctx.stored.clone(),
        out: ctx.out.clone(),
        shutdown: stop.clone(),
        start_no: ctx.start_no,
        registry: Arc::clone(&ctx.registry),
    });
    let mut written = false;
    loop {
        let next = async {
            sleep(quiet.check).await;
            look(quiet.file.clone()).await
        };
        let found = tokio::select! {
            ended = &mut reader => return ended.unwrap_or_else(|e| Err(SourceError {
                source_name: journal.name().to_owned(),
                message: format!("ended abnormally: {e}"),
            })),
            found = next => found,
        };
        let again = !seen.look(found, SystemTime::now(), quiet.after);
        if again && written {
            break;
        }
        written = again;
    }
    tracing::info!(source = journal.name(), %file, "the log file is written again; the journal is left");
    stop.cancel();
    let _ = reader.await;
    Ok(())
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
            let found = file.map(|(written, len)| (hour(written), len));
            assert_eq!(seen.look(found, hour(at), day), quiet, "hour {at}");
            assert_eq!(seen.line, line.map(hour), "hour {at}");
        }

        // With no line seen, as after a restart, the day runs from the rotation or the first look.
        for first in [Some((hour(3), 0)), None] {
            let mut seen = Seen::default();
            assert!(!seen.look(first, hour(3), day));
            assert!(!seen.look(first, hour(26), day));
            assert!(seen.look(first, hour(28), day));
            assert_eq!(seen.line, None);
        }
    }
}
