// Project:   hyperi-agent
// File:      crates/agent-core/src/source.rs
// Purpose:   The contract every source implements
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The contract every source implements.

use std::sync::Arc;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::cursor::{Cursor, Cursors, StoredCursors, StreamId};
use crate::record::Record;
use crate::source_stats::SourceRegistry;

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
    /// Rises with every start of every source: all supervisors draw it from one counter, so a
    /// restarted source always gets a higher number than its earlier start.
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
