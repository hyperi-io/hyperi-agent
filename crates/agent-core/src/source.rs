// Project:   hyperi-agent
// File:      crates/agent-core/src/source.rs
// Purpose:   The contract every source implements
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The contract every source implements.

use std::sync::Arc;

use serde_json::Value;
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::cursor::{Cursor, Cursors, StoredCursors, StreamId};
use crate::record::{self, AgentInfo, Host, Interned, Record, SourceInfo, Stamp, derive_id_from};
use crate::source_stats::{SourceRegistry, SourceStats};
use crate::tags::Dataset;

/// What a source sends into the pipeline.
///
/// An envelope with no record is a position marker: a stream's starting point on its
/// first run, or progress past events its own query filtered out.
#[derive(Debug, Clone)]
pub struct Envelope {
    /// The stream the cursor belongs to.
    pub stream: StreamId,
    /// The event, if any.
    pub record: Option<Record>,
    /// The position just after this envelope.
    pub cursor: Cursor,
    /// Which start of the source sent it, from [`SourceCtx::start_no`].
    pub start_no: u32,
}

/// What a source gets when it starts.
#[derive(Debug)]
pub struct SourceCtx {
    /// Last acknowledged cursor of each of this source's streams. Empty on a first run.
    pub cursors: Cursors,
    /// Every stream's stored cursor as it stands now, for a source that tells another program
    /// how far it has kept.
    pub stored: StoredCursors,
    /// Bounded: a full channel is how a stopped sink holds the source back.
    pub out: mpsc::Sender<Envelope>,
    /// Cancelled at shutdown, and when the pipeline starts the source again from its stored
    /// cursors.
    pub shutdown: CancellationToken,
    /// From [`SourceRegistry::next_start`], so a restarted source always gets a higher number
    /// than its earlier start.
    pub start_no: u32,
    /// Where a source finds its counts, by its configured name, for the heartbeat.
    pub registry: Arc<SourceRegistry>,
}

/// A source failed and will be restarted from its last acknowledged cursors.
#[derive(Debug, thiserror::Error)]
#[error("source {source_name}: {message}")]
pub struct SourceError {
    /// The configured source name.
    pub source_name: String,
    /// What went wrong.
    pub message: String,
}

/// A source of records. Each start reads from the cursors it is given.
///
/// Contract: a source can resume every stream from any cursor it handed out. A stream with
/// no cursor fixes its starting position and sends it as a position marker before reading.
pub trait Source: Send + Sync + 'static {
    /// The configured name.
    fn name(&self) -> &str;

    /// Whether a stream belongs to this source, so the pipeline hands it the right cursors.
    fn owns(&self, stream: &StreamId) -> bool;

    /// Starts reading. Returns `Ok` after shutdown, `Err` when it needs a restart.
    fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>>;
}

/// Why a source reading on a thread of its own stopped.
#[derive(Debug)]
pub enum Halt {
    /// The pipeline closed: not an error, the source stops.
    Closed,
    /// The source needs a restart.
    Failed(String),
}

impl Halt {
    /// `ran` as the pipeline takes it: a closed pipeline ends the source cleanly.
    ///
    /// # Errors
    ///
    /// A [`Halt::Failed`] run, as `source_name`'s error.
    pub fn end(ran: Result<(), Self>, source_name: &str) -> Result<(), SourceError> {
        match ran {
            Ok(()) | Err(Self::Closed) => Ok(()),
            Err(Self::Failed(message)) => Err(SourceError {
                source_name: source_name.to_owned(),
                message,
            }),
        }
    }
}

/// One stream's records on their way to the pipeline, stamped with the source that read them.
pub struct Emitter {
    /// The stream every record and cursor belongs to.
    pub stream: StreamId,
    /// What the source reports to the heartbeat.
    pub stats: Arc<SourceStats>,
    /// The stream its record ids are made from.
    ids: StreamId,
    stamp: Interned<Stamp>,
    dataset: Interned<Dataset>,
    out: mpsc::Sender<Envelope>,
    start_no: u32,
}

impl Emitter {
    /// The source of type `kind` named `name` reading `dataset` from `stream`, as `ctx` started
    /// it.
    #[must_use]
    pub fn new(
        kind: &'static str,
        name: &str,
        stream: StreamId,
        dataset: Interned<Dataset>,
        stamps: (&Host, &AgentInfo),
        ctx: &SourceCtx,
    ) -> Self {
        Self {
            ids: stream.clone(),
            stream,
            stats: ctx.registry.source(name),
            stamp: Interned::new(Stamp {
                host: stamps.0.clone(),
                agent: stamps.1.clone(),
                source: SourceInfo {
                    kind: kind.into(),
                    name: name.into(),
                },
            }),
            dataset,
            out: ctx.out.clone(),
            start_no: ctx.start_no,
        }
    }

    /// Gives a record the id it has in `stream`, where another source reads the same entries.
    #[must_use]
    pub fn with_ids_of(mut self, stream: StreamId) -> Self {
        self.ids = stream;
        self
    }

    /// The id of what `parts` place in this stream, the same each time it is read.
    #[must_use]
    pub fn id(&self, parts: &[&[u8]]) -> String {
        let head = [
            record::id_scope(&self.stamp.host).as_bytes(),
            self.ids.0.as_bytes(),
        ];
        derive_id_from(head.into_iter().chain(parts.iter().copied()))
    }

    /// A record of `event`, read now.
    #[must_use]
    pub fn record(&self, id: String, time: Option<OffsetDateTime>, event: Value) -> Record {
        Record {
            id,
            time,
            collected: OffsetDateTime::now_utc(),
            stamp: self.stamp,
            labels: Interned::default(),
            threat: None,
            tags: self.dataset.into(),
            sequence: None,
            event,
        }
    }

    /// A record saying records may have been lost at `lost`, which with the reason gives it an
    /// id, so a replayed gap keeps it. The keys of `detail` join the event's.
    #[must_use]
    pub fn gap(&self, reason: &str, message: &str, lost: &str, detail: Value) -> Record {
        record::gap_record(
            self.id(&[b"gap", reason.as_bytes(), lost.as_bytes()]),
            self.stamp,
            message,
            reason,
            detail,
        )
        .tagged(self.dataset)
    }

    /// Sends `record` at `cursor`, waiting while the pipeline is full.
    ///
    /// # Errors
    ///
    /// [`Halt::Closed`] once the pipeline has closed.
    pub fn send(&self, record: Option<Record>, cursor: Cursor) -> Result<(), Halt> {
        let envelope = Envelope {
            stream: self.stream.clone(),
            record,
            cursor,
            start_no: self.start_no,
        };
        self.stats
            .send_blocking(&self.out, envelope)
            .map_err(|_| Halt::Closed)
    }
}
