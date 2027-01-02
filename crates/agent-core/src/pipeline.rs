// Project:   hyperi-agent
// File:      crates/agent-core/src/pipeline.rs
// Purpose:   Moves envelopes from sources to the sink and acknowledges cursors in order
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Moves envelopes from sources to the sink and acknowledges cursors in order.
//!
//! Delivery is at-least-once. A stream's cursor is stored only once every record before it
//! is delivered, or rejected and written to the reject file. A crash replays from the last
//! stored cursor.
//!
//! Each record leaves numbered in its stream. The number is stored with the stream's cursor, so
//! a replay after a crash numbers the same records the same way, and a receiver that sees a
//! number missing knows a record was lost on the way to it.
//!
//! With a spool, batches go through it ([`crate::spool`]) and the pipeline reads on while the
//! sink fails. A batch's cursors are stored once the sink has it or a spool sync covers it, in
//! the order the batches left. A batch the spool could not keep sends its streams back to their
//! stored cursors.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::hash::{BuildHasher, RandomState};
use std::io::Write;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use scalo::tiered_sink::{SpoolState, TieredSinkError};
use scalo::transport::DeliveryStatus;
use serde::Serialize;
use time::OffsetDateTime;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::cursor::{Cursor, CursorError, CursorStore, StoredCursors, StreamId};
use crate::file_sink::NdjsonFile;
use crate::filter::RecordFilter;
use crate::memory::MemoryGate;
use crate::own_events::Kind;
use crate::record::{Interned, Labels, Record, Sequence};
use crate::scrub::Tally;
use crate::sink::{Delivery, Sink};
use crate::source::{Envelope, Source, SourceCtx};
use crate::source_stats::{SourceRegistry, SourceStats};
use crate::spool::{SenderParts, SinkSender, Spool, SpoolConfig, Unsettled};
use crate::tags::Tagging;
use crate::tap::{Stage, Tap};

/// How long a stop gives the batch in hand, and then the sources, each.
pub const STOP_GRACE: Duration = Duration::from_secs(5);

/// How long a stop keeps taking what the sources send as they stop. Every send from the stop on
/// shares this and one `stop_grace`. A batch the sink does not take in time is read again at the
/// next start, but a record with no position, such as the agent's own log events, is lost with
/// it.
const STOP_FLUSH: Duration = Duration::from_secs(2);

/// How long the channel stays quiet before a stop stops taking from it.
const STOP_QUIET: Duration = Duration::from_millis(50);

/// How long a stop gives the spool's last sync, which stores the cursors of batches spilled
/// since the one before.
pub const SPOOL_SYNC_GRACE: Duration = Duration::from_secs(1);

/// How long the process may take, once the pipeline has stopped, to end blocking threads still
/// running. A read stuck on a dead mount never returns, and the process leaves it behind.
pub const EXIT_GRACE: Duration = Duration::from_secs(5);

/// The shortest stop a supervisor allows: the Windows service wait hint, and launchd's default
/// `ExitTimeOut`. systemd waits 90 s by default.
pub const STOP_LIMIT: Duration = Duration::from_secs(20);

const _: () = assert!(
    STOP_FLUSH.as_secs()
        + 2 * STOP_GRACE.as_secs()
        + SPOOL_SYNC_GRACE.as_secs()
        + EXIT_GRACE.as_secs()
        <= STOP_LIMIT.as_secs(),
    "a stop that uses every grace period must end inside the shortest supervisor limit"
);

/// Tuning for one pipeline.
#[derive(Debug, Clone)]
pub struct PipelineConfig {
    /// Envelopes buffered between the sources and the batcher.
    pub channel_capacity: usize,
    /// Records in one batch, at most.
    pub max_events: usize,
    /// Serialised bytes in one batch, at most (estimated).
    pub max_bytes: usize,
    /// How long the first envelope of a batch waits for company.
    pub max_wait: Duration,
    /// One delivery attempt's limit.
    pub attempt_timeout: Duration,
    /// Shortest wait between attempts.
    pub backoff_min: Duration,
    /// Longest wait between attempts, while a sink refuses its address or credentials, and between restarts of a failing source.
    pub backoff_max: Duration,
    /// Rejected records in a row, with no delivery between, before the endpoint is probed again.
    pub probe_after_rejects: u32,
    /// How long shutdown waits for sources to stop.
    pub stop_grace: Duration,
    /// How long the sink may fail before the agent warns of it, again each time that long
    /// passes while it keeps failing. Zero turns the warning off.
    pub sink_failing_after: Duration,
    /// The sink's `type` in the config, which labels its send times as the `transport`.
    pub transport: &'static str,
    /// Stamped on every record, the start record included.
    pub labels: Interned<Labels>,
    /// Which `_tags` each record is sent with.
    pub tagging: Tagging,
    /// Stops reading while process memory is over its limit. None means no ceiling.
    pub memory: Option<Arc<MemoryGate>>,
    /// Where `hyperi-agent tap` viewers see records. None when the tap is off.
    pub tap: Option<Arc<Tap>>,
    /// The sink's filter rules, run on every record after its labels are stamped.
    pub sink_filter: Option<Arc<RecordFilter>>,
    /// Holds batches on disk while the sink fails. None stops the sources instead.
    pub spool: Option<SpoolConfig>,
    /// The folder of a spool that is turned off. Records an earlier run left there are sent.
    pub left_over_spool: Option<PathBuf>,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            channel_capacity: 1024,
            max_events: 500,
            max_bytes: 1 << 20,
            max_wait: Duration::from_secs(5),
            attempt_timeout: Duration::from_secs(30),
            backoff_min: Duration::from_millis(500),
            backoff_max: Duration::from_secs(300),
            probe_after_rejects: 10,
            stop_grace: STOP_GRACE,
            sink_failing_after: Duration::from_secs(300),
            transport: "sink",
            labels: Interned::default(),
            tagging: Tagging::default(),
            memory: None,
            tap: None,
            sink_filter: None,
            spool: None,
            left_over_spool: None,
        }
    }
}

/// How often a paused pipeline checks memory again.
const MEMORY_RECHECK: Duration = Duration::from_secs(1);

/// How often a full spool is offered the batch again, on top of scalo's own wait for room.
const SPOOL_FULL_RECHECK: Duration = Duration::from_secs(1);

/// How often a spool that is turned off is checked for records still to send.
const LEFT_OVER_RECHECK: Duration = Duration::from_millis(250);

/// Errors that stop the pipeline.
#[derive(Debug, thiserror::Error)]
pub enum PipelineError {
    /// The stored cursors could not be read.
    #[error(transparent)]
    Cursors(#[from] CursorError),
}

/// Running counts, read by the heartbeat.
#[derive(Debug, Default)]
pub struct PipelineStats {
    /// Records the receiver took, or a sink with no answer wrote.
    pub delivered: AtomicU64,
    /// Records written to the reject file.
    pub rejected: AtomicU64,
    /// Delivery attempts answered with a retry.
    pub retries: AtomicU64,
    /// Times reading paused because memory reached its limit.
    pub memory_pauses: AtomicU64,
    /// Whether reading is paused for memory now.
    pub memory_paused: AtomicBool,
    /// What each source has read, dropped and failed on, by configured name.
    pub sources: Arc<SourceRegistry>,
    /// What scrubbing has found, by rule, layer and kind.
    pub scrub: Arc<Tally>,
    /// When the sink last delivered a batch, in Unix nanoseconds. 0 until it has.
    last_delivered_nanos: AtomicI64,
    has_delivered: AtomicBool,
    /// When the oldest record read and not yet delivered or rejected was collected, in Unix
    /// nanoseconds. 0 when none waits.
    oldest_unread_nanos: AtomicI64,
    /// Records the sink's filter rules dropped.
    filtered: AtomicU64,
    /// What the spool holds, while there is one.
    spool: SpoolGauge,
}

/// What the spool holds, copied from scalo's counts.
#[derive(Debug, Default)]
struct SpoolGauge {
    on: AtomicBool,
    /// The spool is configured and could not be opened.
    unavailable: AtomicBool,
    records: AtomicU64,
    bytes: AtomicU64,
    /// Age of the oldest spilled record in seconds, 0 when the spool is empty.
    oldest_secs: AtomicU64,
    /// When that record was spilled, in Unix nanoseconds, 0 when the spool is empty.
    oldest_nanos: AtomicI64,
}

/// What the spool holds at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SpoolSnapshot {
    /// False when the spool could not be opened, and the pipeline runs without it.
    pub available: bool,
    /// Records spilled and not yet delivered.
    pub records: u64,
    /// The bytes they take on disk, compressed.
    pub bytes: u64,
    /// Seconds since the oldest of them was spilled, 0 when there are none.
    pub oldest_age_secs: u64,
}

/// A copy of [`PipelineStats`] at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct StatsSnapshot {
    /// Records the receiver took, or a sink with no answer wrote.
    pub delivered: u64,
    /// Records written to the reject file.
    pub rejected: u64,
    /// Delivery attempts answered with a retry.
    pub retries: u64,
    /// Source restarts after a failure.
    pub restarts: u64,
    /// Times reading paused because memory reached its limit.
    pub memory_pauses: u64,
    /// Whether reading is paused for memory now.
    pub memory_paused: bool,
    /// Records the sink's filter rules dropped.
    pub filtered: u64,
    /// What the spool holds. None when there is no spool.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spool: Option<SpoolSnapshot>,
}

impl PipelineStats {
    /// Counts a record the sink's filter rules dropped.
    pub fn note_filtered(&self) {
        self.filtered.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts a delivery attempt answered with a retry.
    pub(crate) fn note_retry(&self) {
        self.retries.fetch_add(1, Ordering::Relaxed);
    }

    /// Notes what the spool holds, or that there is no spool.
    pub(crate) fn note_spool(&self, state: Option<SpoolState>) {
        let gauge = &self.spool;
        gauge.on.store(state.is_some(), Ordering::Relaxed);
        gauge.unavailable.store(false, Ordering::Relaxed);
        let state = state.unwrap_or(SpoolState {
            entries: 0,
            bytes: 0,
            oldest_age: None,
        });
        gauge.records.store(state.entries, Ordering::Relaxed);
        gauge.bytes.store(state.bytes, Ordering::Relaxed);
        let oldest = state.oldest_age.map_or_default(|age| age.as_secs());
        gauge.oldest_secs.store(oldest, Ordering::Relaxed);
        let spilled = state
            .oldest_age
            .map_or(0, |age| unix_nanos(OffsetDateTime::now_utc() - age));
        gauge.oldest_nanos.store(spilled, Ordering::Relaxed);
    }

    /// Notes a configured spool that could not be opened.
    fn note_spool_unavailable(&self) {
        self.note_spool(Some(SpoolState {
            entries: 0,
            bytes: 0,
            oldest_age: None,
        }));
        self.spool.unavailable.store(true, Ordering::Relaxed);
    }

    fn spool_snapshot(&self) -> Option<SpoolSnapshot> {
        let gauge = &self.spool;
        gauge.on.load(Ordering::Relaxed).then(|| SpoolSnapshot {
            available: !gauge.unavailable.load(Ordering::Relaxed),
            records: gauge.records.load(Ordering::Relaxed),
            bytes: gauge.bytes.load(Ordering::Relaxed),
            oldest_age_secs: gauge.oldest_secs.load(Ordering::Relaxed),
        })
    }

    /// Counts `records` as stored, and notes when.
    pub fn record_delivery(&self, records: u64) {
        self.delivered.fetch_add(records, Ordering::Relaxed);
        let now = unix_nanos(OffsetDateTime::now_utc());
        self.last_delivered_nanos.store(now, Ordering::Relaxed);
        self.note_first_delivery();
    }

    /// Logs the first delivery since the start, so a new install shows that records get out. The
    /// start record is one, as a quiet host can have nothing else to send for hours.
    fn note_first_delivery(&self) {
        if !self.has_delivered.swap(true, Ordering::Relaxed) {
            tracing::info!("the first records since the start are delivered");
        }
    }

    /// When the sink last delivered a batch, or `None` before it has.
    #[must_use]
    pub fn last_delivered(&self) -> Option<OffsetDateTime> {
        from_unix_nanos(self.last_delivered_nanos.load(Ordering::Relaxed))
    }

    /// When the oldest record that is read but neither delivered nor rejected was collected,
    /// or `None` when nothing waits. A record held in a source's channel is not counted until
    /// the pipeline takes it, which it does as the batch has room. One in the spool counts from
    /// when it was spilled.
    #[must_use]
    pub fn oldest_unread(&self) -> Option<OffsetDateTime> {
        [&self.oldest_unread_nanos, &self.spool.oldest_nanos]
            .into_iter()
            .filter_map(|nanos| from_unix_nanos(nanos.load(Ordering::Relaxed)))
            .min()
    }

    /// The counts now.
    #[must_use]
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            delivered: self.delivered.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            retries: self.retries.load(Ordering::Relaxed),
            restarts: self.sources.restarts(),
            memory_pauses: self.memory_pauses.load(Ordering::Relaxed),
            memory_paused: self.memory_paused.load(Ordering::Relaxed),
            filtered: self.filtered.load(Ordering::Relaxed),
            spool: self.spool_snapshot(),
        }
    }
}

fn unix_nanos(at: OffsetDateTime) -> i64 {
    i64::try_from(at.unix_timestamp_nanos()).unwrap_or(0)
}

fn from_unix_nanos(nanos: i64) -> Option<OffsetDateTime> {
    if nanos > 0 {
        OffsetDateTime::from_unix_timestamp_nanos(i128::from(nanos)).ok()
    } else {
        None
    }
}

/// Sources, a sink and the state that ties them together.
pub struct Pipeline {
    sources: Vec<Arc<dyn Source>>,
    sink: Arc<dyn Sink>,
    store: CursorStore,
    rejects: NdjsonFile,
    start_record: Record,
    config: PipelineConfig,
    stats: Arc<PipelineStats>,
}

impl Pipeline {
    /// A pipeline. `start_record` is delivered first after every start, alone, and proves the
    /// endpoint takes the agent's envelope before any record may be rejected.
    #[must_use]
    pub fn new(
        sources: Vec<Arc<dyn Source>>,
        sink: Arc<dyn Sink>,
        store: CursorStore,
        rejects: NdjsonFile,
        mut start_record: Record,
        config: PipelineConfig,
        stats: Arc<PipelineStats>,
    ) -> Self {
        start_record.labels = config.labels;
        start_record.tags = config.tagging.of(start_record.tags);
        Self {
            sources,
            sink,
            store,
            rejects,
            start_record,
            config,
            stats,
        }
    }

    /// The tap this pipeline offers its records to.
    #[must_use]
    pub const fn tap(&self) -> Option<&Arc<Tap>> {
        self.config.tap.as_ref()
    }

    /// Runs until `shutdown` is cancelled.
    ///
    /// # Errors
    ///
    /// Returns [`PipelineError::Cursors`] when the stored cursors cannot be read at start.
    pub async fn run(self, shutdown: CancellationToken) -> Result<(), PipelineError> {
        self.stats.sources.begin_run();
        // This run may have no limit to clear it.
        self.stats.memory_paused.store(false, Ordering::Relaxed);
        self.stats
            .sources
            .set_waits(self.config.backoff_min, self.config.backoff_max);
        let acked = StoredCursors::shared(Arc::new(Mutex::new(self.store.load()?)));
        let sequences = self.store.sequences()?;
        let spool = match &self.config.spool {
            // One an earlier run still holds can take longer to open than a stop may last.
            Some(config) => match shutdown.run_until_cancelled(self.open_spool(config)).await {
                Some(opened) => opened,
                None => return Ok(()),
            },
            None => None,
        };
        let spool_unavailable = self.config.spool.is_some() && spool.is_none();
        let (tx, mut rx) = mpsc::channel(self.config.channel_capacity.max(1));
        let (restart, restarts) = watch::channel(0_u64);

        let mut supervisors = JoinSet::new();
        for source in &self.sources {
            supervisors.spawn(supervise(
                Arc::clone(source),
                Supervisor {
                    acked: acked.clone(),
                    out: tx.clone(),
                    shutdown: shutdown.clone(),
                    restarts: restarts.clone(),
                    stop_grace: self.config.stop_grace,
                    registry: Arc::clone(&self.stats.sources),
                },
            ));
        }
        drop(tx);

        {
            let mut batcher = Batcher::new(
                &self,
                acked.clone(),
                sequences,
                shutdown.clone(),
                spool.as_ref().map(|spool| Spooling {
                    spool,
                    unsettled: Unsettled::default(),
                    restart,
                    floor: 0,
                    waiting: HashSet::new(),
                }),
            );
            let sending = async {
                batcher.run(&mut rx).await;
                batcher.finish().await;
            };
            tokio::join!(sending, self.send_left_over(&shutdown));
        }

        rx.close();
        let sources = async {
            let stopped = tokio::time::timeout(self.config.stop_grace, async {
                while supervisors.join_next().await.is_some() {}
            })
            .await;
            if stopped.is_err() {
                tracing::warn!("sources did not stop within the grace period; aborting them");
                supervisors.abort_all();
            }
        };
        let stop_by = Instant::now() + self.config.stop_grace;
        let spool = async {
            if let Some(spool) = spool {
                // The rest is the sink's, as a drain under way can take all it's given.
                spool.close(self.config.stop_grace * 4 / 5).await;
            }
            let closed = tokio::time::timeout_at(stop_by, self.sink.close()).await;
            if closed.is_err() {
                tracing::warn!("the sink did not finish within the grace period");
            }
        };
        tokio::join!(sources, spool);
        if spool_unavailable {
            self.stats.note_spool(None);
        }
        Ok(())
    }

    /// Opens the spool. One that will not open is logged, and the pipeline runs without it:
    /// cursors hold while the sink fails, so nothing is lost.
    async fn open_spool(&self, config: &SpoolConfig) -> Option<Spool> {
        match Spool::open(config, || self.sink_sender(self.config.sink_failing_after)).await {
            Ok(spool) => Some(spool),
            Err(e) => {
                tracing::error!(
                    error = %e,
                    path = %config.dir.display(),
                    "the spool could not be opened; running without it, so reading stops while the sink fails"
                );
                self.stats.note_spool_unavailable();
                None
            }
        }
    }

    /// Sends what an earlier run left in a spool since turned off, beside what the sources read
    /// now. Their cursors passed those records when they were spilled, so nothing else has them.
    async fn send_left_over(&self, shutdown: &CancellationToken) {
        let Some(dir) = (self.config.left_over_spool.as_ref()).filter(|dir| dir.is_dir()) else {
            return;
        };
        let config = SpoolConfig::left_over(dir.clone());
        // The batcher says when the sink is failing, so this sender does not.
        let opened = tokio::select! {
            () = shutdown.cancelled() => return,
            opened = Spool::open(&config, || self.sink_sender(Duration::ZERO)) => opened,
        };
        let spool = match opened {
            Ok(spool) => spool,
            Err(e) => {
                tracing::error!(error = %e, path = %dir.display(), "the spool is off and could not be opened; any records it holds are not sent");
                return;
            }
        };
        let held = spool.records();
        if held > 0 {
            tracing::warn!(records = held, path = %dir.display(), "the spool is off and still holds records; sending them");
        }
        while spool.records() > 0 && !shutdown.is_cancelled() {
            tokio::select! {
                () = shutdown.cancelled() => {}
                () = tokio::time::sleep(LEFT_OVER_RECHECK) => {}
            }
        }
        if held > 0 && spool.records() == 0 {
            tracing::info!(path = %dir.display(), "the spool that is off is empty now");
        }
        spool.close(self.config.stop_grace).await;
    }

    /// The sink as the spool sends to it.
    fn sink_sender(&self, sink_failing_after: Duration) -> SinkSender {
        SinkSender::new(SenderParts {
            sink: Arc::clone(&self.sink),
            start_record: self.start_record.clone(),
            rejects: self.rejects.clone(),
            stats: Arc::clone(&self.stats),
            transport: self.config.transport,
            attempt_timeout: self.config.attempt_timeout,
            backoff_min: self.config.backoff_min,
            backoff_max: self.config.backoff_max,
            max_events: self.config.max_events,
            max_bytes: self.config.max_bytes,
            probe_after_rejects: self.config.probe_after_rejects,
            sink_failing_after,
        })
    }
}

/// What a source's supervisor shares with the pipeline.
pub(crate) struct Supervisor {
    acked: StoredCursors,
    out: mpsc::Sender<Envelope>,
    shutdown: CancellationToken,
    /// Changes when the pipeline sends every source back to its stored cursors.
    restarts: watch::Receiver<u64>,
    /// How long a source sent back has to stop.
    stop_grace: Duration,
    registry: Arc<SourceRegistry>,
}

impl Supervisor {
    /// For a source that the source of `ctx` runs, until `shutdown`. The pipeline sends the
    /// parent back, and the parent stops it.
    pub(crate) fn within(ctx: &SourceCtx, shutdown: CancellationToken) -> Self {
        Self {
            acked: ctx.stored.clone(),
            out: ctx.out.clone(),
            shutdown,
            restarts: watch::channel(0).1,
            stop_grace: Duration::ZERO,
            registry: Arc::clone(&ctx.registry),
        }
    }
}

/// Starts a source and restarts it from its acknowledged cursors until shutdown, at once when
/// the pipeline asks and after a backoff when it fails.
pub(crate) async fn supervise(source: Arc<dyn Source>, shared: Supervisor) {
    let Supervisor {
        acked,
        out,
        shutdown,
        mut restarts,
        stop_grace,
        registry,
    } = shared;
    let mut backoff = registry.backoff();
    loop {
        restarts.borrow_and_update();
        // Taken first, so what a start sends from cursors read before the sources went back is
        // dropped.
        let start_no = registry.next_start();
        let cursors = acked.matching(|stream| source.owns(stream)).await;
        if shutdown.is_cancelled() {
            return;
        }
        let run = shutdown.child_token();
        let ctx = SourceCtx {
            cursors,
            stored: acked.clone(),
            out: out.clone(),
            shutdown: run.clone(),
            start_no,
            registry: Arc::clone(&registry),
        };
        let started = Instant::now();
        let mut task = source.spawn(ctx);
        let outcome = tokio::select! {
            outcome = &mut task => outcome,
            Ok(()) = restarts.changed() => {
                run.cancel();
                if tokio::time::timeout(stop_grace, &mut task).await.is_err() {
                    tracing::warn!(source = source.name(), "source did not stop within the grace period; aborting it");
                    task.abort();
                }
                if shutdown.is_cancelled() {
                    return;
                }
                continue;
            }
        };
        let ran = started.elapsed();
        if shutdown.is_cancelled() {
            return;
        }
        match outcome {
            Ok(Ok(())) => {
                tracing::warn!(
                    source = source.name(),
                    "source stopped on its own; restarting"
                );
                registry.note_restart(source.name(), "stopped without being asked to");
            }
            Ok(Err(e)) => {
                tracing::error!(error = %e, "source failed; restarting");
                registry.note_restart(&e.source_name, &e.message);
            }
            Err(e) if e.is_panic() => {
                tracing::error!(source = source.name(), error = %e, "source panicked; restarting");
                registry.note_restart(source.name(), &format!("panicked: {e}"));
            }
            Err(e) => {
                tracing::error!(source = source.name(), error = %e, "source task ended abnormally; restarting");
                registry.note_restart(source.name(), &format!("ended abnormally: {e}"));
            }
        }
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = tokio::time::sleep(backoff.after_run(ran)) => {}
        }
    }
}

/// One line of the reject file.
#[derive(Serialize)]
pub(crate) struct RejectEntry<'a> {
    pub reason: &'a str,
    pub record: &'a Record,
}

struct Batcher<'p> {
    sink: &'p dyn Sink,
    store: &'p CursorStore,
    rejects: &'p NdjsonFile,
    start_record: &'p Record,
    config: &'p PipelineConfig,
    stats: &'p PipelineStats,
    acked: StoredCursors,
    /// The number of the last record each stream sent, stored with its cursor.
    sequences: HashMap<StreamId, u64>,
    shutdown: CancellationToken,
    pending: Vec<Envelope>,
    pending_bytes: usize,
    pending_records: usize,
    /// `collected` of the oldest record in `pending`, in Unix nanoseconds.
    pending_oldest: Option<i64>,
    /// The same for the batch being delivered, which has left `pending`.
    in_flight_oldest: Option<i64>,
    first_at: Option<Instant>,
    latest_start: HashMap<StreamId, u32>,
    /// Cursors and record numbers a failed write left out, which the next commit stores.
    unstored: (HashMap<StreamId, Cursor>, HashMap<StreamId, u64>),
    /// Where each new stream starts, when that couldn't be stored at once. Kept only with a
    /// spool, which can lose the batch a start waits in.
    starts: HashMap<StreamId, Cursor>,
    confirmed: bool,
    rejects_in_a_row: u32,
    /// Whether the last cursor commit failed, so a failure is logged once and its end noted.
    store_failing: AtomicBool,
    backoff: Backoff,
    memory_paused: bool,
    sink_down: SinkDown,
    /// The counts of the source that stamps each source name, looked up once. None for a name
    /// no source counts under, such as the agent's heartbeat.
    owners: HashMap<String, Option<Arc<SourceStats>>>,
    spooling: Option<Spooling<'p>>,
    /// When every send must have ended, set as the shutdown is seen.
    stop_by: Option<Instant>,
}

/// The batcher's side of the spool.
struct Spooling<'p> {
    spool: &'p Spool,
    /// Batches sent and not yet settled, in the order they left.
    unsettled: Unsettled,
    /// Sends every source back to its stored cursors.
    restart: watch::Sender<u64>,
    /// Envelopes from a start at or below this number were read before a restart, and are
    /// read again after it.
    floor: u32,
    /// The streams of a batch waiting for room, which is neither pending nor unsettled.
    waiting: HashSet<StreamId>,
}

/// How long the sink has been failing, and when that was last said.
#[derive(Default)]
pub(crate) struct SinkDown {
    since: Option<Instant>,
    said: Option<Instant>,
}

impl SinkDown {
    /// Notes a failed attempt, and warns, as an event that ships once the sink is back, when
    /// the sink has been failing for `after`.
    pub(crate) fn note_failed(&mut self, after: Duration, reason: &str) {
        if let Some(down) = self.failed(Instant::now(), after) {
            tracing::warn!(
                agent_event = Kind::SinkFailing.name(),
                down_secs = down.as_secs(),
                reason,
                "the sink has been failing for {}s",
                down.as_secs()
            );
        }
    }

    /// Notes a delivery, and says the sink works again when its failure was said.
    pub(crate) fn note_delivered(&mut self) {
        if let Some(down) = self.recovered(Instant::now()) {
            tracing::info!(
                agent_event = Kind::SinkRecovered.name(),
                down_secs = down.as_secs(),
                "the sink works again after {}s",
                down.as_secs()
            );
        }
    }

    /// Notes a failed attempt. Returns how long the sink has been failing when it has been
    /// `after` and that long has passed since it was last said.
    fn failed(&mut self, now: Instant, after: Duration) -> Option<Duration> {
        let down = now - *self.since.get_or_insert(now);
        let due = !after.is_zero() && down >= after && self.said.is_none_or(|at| now - at >= after);
        due.then(|| {
            self.said = Some(now);
            down
        })
    }

    /// Notes a delivery. Returns how long the sink was failing, when that was said.
    fn recovered(&mut self, now: Instant) -> Option<Duration> {
        let since = self.since.take()?;
        self.said.take().map(|_| now - since)
    }
}

/// Delivery stopped because the pipeline is shutting down.
struct Stopped;

impl<'p> Batcher<'p> {
    fn new(
        pipeline: &'p Pipeline,
        acked: StoredCursors,
        sequences: HashMap<StreamId, u64>,
        shutdown: CancellationToken,
        spooling: Option<Spooling<'p>>,
    ) -> Self {
        let config = &pipeline.config;
        Self {
            sink: pipeline.sink.as_ref(),
            store: &pipeline.store,
            rejects: &pipeline.rejects,
            start_record: &pipeline.start_record,
            config,
            stats: &pipeline.stats,
            acked,
            sequences,
            shutdown,
            pending: Vec::new(),
            pending_bytes: 0,
            pending_records: 0,
            pending_oldest: None,
            in_flight_oldest: None,
            first_at: None,
            latest_start: HashMap::new(),
            unstored: (HashMap::new(), HashMap::new()),
            starts: HashMap::new(),
            confirmed: false,
            rejects_in_a_row: 0,
            store_failing: AtomicBool::new(false),
            backoff: Backoff::new(config.backoff_min, config.backoff_max),
            memory_paused: false,
            sink_down: SinkDown::default(),
            owners: HashMap::new(),
            spooling,
            stop_by: None,
        }
    }

    /// When every send must have ended, counted from the first call after the shutdown.
    fn stop_by(&mut self) -> Instant {
        let grace = STOP_FLUSH + self.config.stop_grace;
        *self.stop_by.get_or_insert_with(|| Instant::now() + grace)
    }

    /// Counts a record out of the channel against its source, which stamps its name on it.
    fn left_channel(&mut self, name: &str) {
        if let Some(found) = self.owners.get(name) {
            if let Some(stats) = found {
                stats.note_left_channel();
            }
            return;
        }
        let found = self.stats.sources.find(name);
        if let Some(stats) = &found {
            stats.note_left_channel();
        }
        self.owners.insert(name.to_owned(), found);
    }

    fn sink_failed(&mut self, reason: &str) {
        self.sink_down
            .note_failed(self.config.sink_failing_after, reason);
    }

    fn sink_delivered(&mut self) {
        self.sink_down.note_delivered();
    }

    async fn run(&mut self, rx: &mut mpsc::Receiver<Envelope>) {
        self.publish_oldest();
        // The start record goes first, so the receiver sees every start and the envelope is
        // proven before anything can be rejected. Meanwhile new streams' starting positions
        // are stored and records are buffered up to one batch. The spool's sender probes itself.
        if self.spooling.is_none() && self.probe(Some(&mut *rx)).await.is_err() {
            return;
        }
        loop {
            let flush_at = self.first_at.map(|at| at + self.config.max_wait);
            let held = self.check_memory();
            tokio::select! {
                biased;
                () = self.shutdown.cancelled() => {
                    self.flush_at_stop(rx).await;
                    return;
                }
                Some((id, status)) = next_report(self.spooling.as_mut()) => {
                    if let Some(spooling) = &mut self.spooling {
                        spooling.unsettled.note(id, status);
                    }
                    self.settle().await;
                }
                () = sleep_until_opt(flush_at) => {
                    if self.flush().await.is_err() {
                        return;
                    }
                }
                () = tokio::time::sleep(MEMORY_RECHECK), if held => {}
                received = rx.recv(), if !held => {
                    let Some(envelope) = received else { return };
                    self.accept(envelope, rx).await;
                    let full = self.pending_records >= self.config.max_events
                        || self.pending_bytes >= self.config.max_bytes;
                    if full && self.flush().await.is_err() {
                        return;
                    }
                }
            }
        }
    }

    /// Whether reading is paused for memory. A pause leaves the channel to fill, so sources
    /// block on it and no cursor moves. The pending batch still flushes, which frees memory.
    fn check_memory(&mut self) -> bool {
        let Some(gate) = &self.config.memory else {
            return false;
        };
        let paused = gate.paused(self.memory_paused);
        if paused != self.memory_paused {
            self.memory_paused = paused;
            self.stats.memory_paused.store(paused, Ordering::Relaxed);
            if paused {
                self.stats.memory_pauses.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    used_mb = gate.used_mb(),
                    limit_mb = gate.limit_mb(),
                    "memory at its limit; reading paused"
                );
            } else {
                tracing::info!(
                    used_mb = gate.used_mb(),
                    limit_mb = gate.limit_mb(),
                    "memory back under its limit; reading resumed"
                );
            }
        }
        paused
    }

    /// Stores a new stream's starting position at once and adds anything else to the batch. The
    /// positions waiting behind it in `rx` go to the store in the same write, as a first listing
    /// sends one for every file.
    async fn accept(&mut self, envelope: Envelope, rx: &mut mpsc::Receiver<Envelope>) {
        let mut next = Some(envelope);
        while let Some(envelope) = next.take() {
            if let Some(record) = &envelope.record {
                self.left_channel(&record.stamp.source.name);
            }
            if self.is_read_again(&envelope) {
                continue;
            }
            if !self.is_start_marker(&envelope) {
                self.push(envelope);
                continue;
            }
            let mut markers = HashMap::from([(envelope.stream.clone(), envelope)]);
            while let Ok(envelope) = rx.try_recv() {
                if !self.is_start_marker(&envelope) || markers.contains_key(&envelope.stream) {
                    next = Some(envelope);
                    break;
                }
                markers.insert(envelope.stream.clone(), envelope);
            }
            markers.retain(|_, marker| !self.is_stale(marker));
            let cursors: HashMap<_, _> = markers
                .iter()
                .map(|(stream, marker)| (stream.clone(), marker.cursor.clone()))
                .collect();
            // Shown before the write, as a source that starts again during a failing one needs them.
            self.acked.lock().extend(cursors.clone());
            if !self.commit(cursors, HashMap::new()).await {
                for (stream, marker) in markers {
                    if self.spooling.is_some() {
                        self.starts.insert(stream, marker.cursor.clone());
                    }
                    self.push(marker);
                }
            }
        }
    }

    /// Whether a later start of its source has already sent for this stream.
    fn is_stale(&self, envelope: &Envelope) -> bool {
        self.latest_start
            .get(&envelope.stream)
            .is_some_and(|latest| envelope.start_no < *latest)
    }

    /// Whether it was read before the sources went back to their stored cursors.
    fn is_read_again(&self, envelope: &Envelope) -> bool {
        (self.spooling.as_ref()).is_some_and(|s| envelope.start_no <= s.floor)
    }

    /// A position with no record, for a stream that has no stored cursor and nothing waiting, in
    /// the spool either.
    fn is_start_marker(&self, envelope: &Envelope) -> bool {
        let is_spooled =
            self.spooling.is_some() && self.latest_start.contains_key(&envelope.stream);
        envelope.record.is_none()
            && !is_spooled
            && !self.is_read_again(envelope)
            && !envelope.cursor.is_forget()
            && !self.acked.lock().contains_key(&envelope.stream)
            && !self.pending.iter().any(|e| e.stream == envelope.stream)
    }

    const fn has_room(&self) -> bool {
        self.pending_records < self.config.max_events && self.pending_bytes < self.config.max_bytes
    }

    /// Adds an envelope, dropping it or older ones when a stream's source has restarted.
    fn push(&mut self, mut envelope: Envelope) {
        if let Some(record) = &mut envelope.record {
            record.labels = self.config.labels;
            record.tags = self.config.tagging.of(record.tags);
        }
        if let (Some(tap), Some(record)) = (&self.config.tap, &envelope.record) {
            tap.offer(Stage::Before, record);
        }
        if let (Some(filter), Some(record)) = (&self.config.sink_filter, &mut envelope.record)
            && !filter.apply(record)
        {
            envelope.record = None;
        }
        let latest = self
            .latest_start
            .entry(envelope.stream.clone())
            .or_insert(envelope.start_no);
        if envelope.start_no < *latest {
            return;
        }
        if envelope.start_no > *latest {
            *latest = envelope.start_no;
            let (stream, start_no) = (envelope.stream.clone(), envelope.start_no);
            self.pending
                .retain(|e| e.stream != stream || e.start_no >= start_no);
            self.recount();
        }
        if let Some(record) = &envelope.record {
            self.pending_records += 1;
            self.pending_bytes += estimate_bytes(record);
            let collected = unix_nanos(record.collected);
            self.pending_oldest = Some(self.pending_oldest.map_or(collected, |o| o.min(collected)));
            if let Some(tap) = &self.config.tap {
                tap.offer(Stage::After, record);
            }
        }
        self.first_at.get_or_insert_with(Instant::now);
        // Only a stream's last cursor in a batch is stored, so filtered records in a row share an
        // envelope and a sink that is down holds no more of them than there are streams.
        if envelope.record.is_none()
            && let Some(last) =
                (self.pending.iter_mut().rev()).find(|e| e.stream == envelope.stream)
        {
            last.cursor = envelope.cursor;
            return;
        }
        self.pending.push(envelope);
        self.publish_oldest();
    }

    fn recount(&mut self) {
        let records = self.pending.iter().filter_map(|e| e.record.as_ref());
        self.pending_records = records.clone().count();
        self.pending_bytes = records.clone().map(estimate_bytes).sum();
        self.pending_oldest = records.map(|r| unix_nanos(r.collected)).min();
    }

    /// Publishes the oldest record the pipeline holds, the batch being delivered included.
    fn publish_oldest(&self) {
        let oldest = [self.pending_oldest, self.in_flight_oldest]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(0);
        self.stats
            .oldest_unread_nanos
            .store(oldest, Ordering::Relaxed);
    }

    /// Sends the records in hand when the agent stops. Only the intake is timed: a timeout
    /// around `flush` could drop it after the sink took the batch, before its cursors are stored.
    async fn flush_at_stop(&mut self, rx: &mut mpsc::Receiver<Envelope>) {
        let until = (Instant::now() + STOP_FLUSH).min(self.stop_by());
        let drained = self.drain(rx, until).await.is_ok();
        let flushed = self.pending.is_empty() || self.flush().await.is_ok();
        if !(drained && flushed) {
            tracing::warn!(
                local_only = true,
                "records in hand were not all sent before the stop; they are read again at the next start"
            );
        }
    }

    /// Takes what the sources send until the channel is quiet for [`STOP_QUIET`] or closes,
    /// sending each batch that fills. Still taking at `until` is an error: what is left unread
    /// waits for the next start.
    async fn drain(
        &mut self,
        rx: &mut mpsc::Receiver<Envelope>,
        until: tokio::time::Instant,
    ) -> Result<(), Stopped> {
        loop {
            let quiet = (tokio::time::Instant::now() + STOP_QUIET).min(until);
            let Ok(Some(envelope)) = tokio::time::timeout_at(quiet, rx.recv()).await else {
                return if tokio::time::Instant::now() < until {
                    Ok(())
                } else {
                    Err(Stopped)
                };
            };
            self.accept(envelope, rx).await;
            if self.pending_records >= self.config.max_events
                || self.pending_bytes >= self.config.max_bytes
            {
                self.flush().await?;
            }
        }
    }

    /// Resolves every record in the pending batch, then stores its cursors. Through the spool,
    /// its cursors are stored once its piece reports.
    async fn flush(&mut self) -> Result<(), Stopped> {
        // Going back drops the pending batch, which is read again behind the lost one.
        if self.settle().await {
            return Ok(());
        }
        let mut pending = std::mem::take(&mut self.pending);
        self.pending_records = 0;
        self.pending_bytes = 0;
        self.first_at = None;
        self.number(&mut pending);

        let mut records: Vec<Record> = Vec::with_capacity(pending.len());
        let mut last: HashMap<StreamId, Cursor> = HashMap::new();
        for envelope in pending {
            records.extend(envelope.record);
            last.insert(envelope.stream, envelope.cursor);
        }
        for stream in last.iter().filter(|(_, c)| c.is_forget()).map(|(s, _)| s) {
            self.sequences.remove(stream);
        }
        let sequences: HashMap<StreamId, u64> = last
            .keys()
            .filter_map(|s| self.sequences.get(s).map(|n| (s.clone(), *n)))
            .collect();

        self.in_flight_oldest = records.iter().map(|r| unix_nanos(r.collected)).min();
        self.pending_oldest = None;
        self.publish_oldest();
        if self.spooling.is_some() {
            self.spill(&records, last, sequences).await?;
            self.in_flight_oldest = None;
            self.publish_oldest();
            self.settle().await;
            return Ok(());
        }
        if !records.is_empty() {
            self.resolve(&records).await?;
        }
        self.in_flight_oldest = None;
        self.publish_oldest();
        self.commit(last, sequences).await;
        Ok(())
    }

    /// Sends `records` through the spool, holding the batcher while the spool is full or
    /// cannot be written. The batch is dropped when the sources go back to read it again.
    async fn spill(
        &mut self,
        records: &[Record],
        cursors: HashMap<StreamId, Cursor>,
        sequences: HashMap<StreamId, u64>,
    ) -> Result<(), Stopped> {
        let encoded = crate::spool::encode(records);
        let Some(spooling) = &mut self.spooling else {
            return Ok(());
        };
        if encoded.is_empty() {
            spooling.unsettled.resolved(cursors, sequences);
            return Ok(());
        }
        let spool = spooling.spool;
        let mut full = false;
        loop {
            let Some(spooling) = &mut self.spooling else {
                return Ok(());
            };
            let (id, piece) = spooling.unsettled.piece(cursors.clone(), sequences.clone());
            let sent = self.receiving(spool.send(&encoded, piece), None).await?;
            let Err(e) = sent else {
                if full {
                    tracing::info!("the spool has room again; reading resumes");
                }
                self.backoff.reset();
                if let Some(spooling) = &mut self.spooling {
                    spooling.waiting.clear();
                }
                return Ok(());
            };
            if let Some(spooling) = &mut self.spooling {
                spooling.unsettled.abandon(id);
                spooling.waiting = cursors.keys().cloned().collect();
            }
            self.stats.note_retry();
            match e {
                TieredSinkError::SpoolFull(_) | TieredSinkError::DiskUnavailable => {
                    if !full {
                        tracing::warn!(error = %e, "the spool is full; reading holds until the sink takes some of it");
                        full = true;
                    }
                    if self.hold_for_room().await? {
                        return Ok(());
                    }
                }
                e => {
                    tracing::error!(local_only = true, error = %e, records = records.len(), "the spool did not take the batch; retrying");
                    self.rest().await?;
                }
            }
        }
    }

    /// Stores the cursors of the batches the spool has settled, in the order they left. A
    /// batch it did not keep sends every source back to its stored cursors, which is `true`.
    async fn settle(&mut self) -> bool {
        let Some(spooling) = &mut self.spooling else {
            return false;
        };
        let settled = spooling.unsettled.settle();
        if !settled.cursors.is_empty() {
            self.commit(settled.cursors, settled.sequences).await;
        }
        // A stop goes back too, or a later batch could store its cursor past the lost one.
        if let Some(status) = settled.failed {
            self.read_again(status).await;
            return true;
        }
        false
    }

    /// Drops what was read past the stored cursors and restarts every source from them, so
    /// the records of a batch the spool did not keep are read again.
    async fn read_again(&mut self, status: DeliveryStatus) {
        tracing::warn!(
            local_only = true,
            ?status,
            "a batch was not stored in the spool; reading again from the stored cursors"
        );
        self.stats.note_retry();
        self.pending.clear();
        self.recount();
        self.first_at = None;
        self.publish_oldest();
        // The starts are stored first: a source with none takes the file for new and may start at
        // its end.
        let starts = std::mem::take(&mut self.starts);
        // What a failed write left behind is read again too, and numbered again as it is.
        self.unstored = (HashMap::new(), HashMap::new());
        if !self.commit(starts.clone(), HashMap::new()).await {
            self.acked.lock().extend(starts.clone());
            self.starts = starts;
        }
        self.latest_start.clear();
        let store = self.store.clone();
        match tokio::task::spawn_blocking(move || store.sequences()).await {
            Ok(Ok(stored)) => self.sequences = stored,
            Ok(Err(e)) => {
                tracing::error!(error = %e, "stored record numbers not read; numbering carries on");
            }
            Err(e) => {
                tracing::error!(error = %e, "stored record numbers not read; numbering carries on");
            }
        }
        if let Some(spooling) = &mut self.spooling {
            spooling.waiting.clear();
            spooling.floor = self.stats.sources.last_start();
            spooling.restart.send_modify(|n| *n += 1);
        }
    }

    /// Syncs the spool once more and stores the cursors that sync and earlier ones settled.
    async fn finish(&mut self) {
        let Some(spooling) = &self.spooling else {
            return;
        };
        let synced: Result<(), String> =
            tokio::time::timeout(SPOOL_SYNC_GRACE, spooling.spool.sync())
                .await
                .map_err(|_| "it did not finish in time".to_owned())
                .and_then(|synced| synced.map_err(|e| e.to_string()));
        if let Err(error) = synced {
            tracing::warn!(%error, "the spool's last sync failed; its batches are read again at the next start");
        }
        self.settle().await;
    }

    /// Numbers each record in its stream, in the order the stream sent them. Done as a batch
    /// leaves rather than as an envelope arrives, so envelopes dropped for a source restart
    /// take no number.
    fn number(&mut self, pending: &mut [Envelope]) {
        for envelope in pending {
            let Some(record) = &mut envelope.record else {
                continue;
            };
            let seq = self.sequences.entry(envelope.stream.clone()).or_insert(0);
            *seq += 1;
            record.sequence = Some(Sequence {
                stream: envelope.stream.0.clone(),
                seq: *seq,
            });
        }
    }

    /// Delivers `records`, narrowing a rejected batch down to the record at fault.
    async fn resolve(&mut self, records: &[Record]) -> Result<(), Stopped> {
        let mut ranges = vec![(0, records.len())];
        while let Some((start, end)) = ranges.pop() {
            loop {
                if !self.confirmed {
                    self.probe(None).await?;
                }
                match self.attempt(&records[start..end]).await? {
                    Delivery::Delivered => {
                        self.stats.record_delivery((end - start) as u64);
                        self.rejects_in_a_row = 0;
                        self.backoff.reset();
                        self.sink_delivered();
                        break;
                    }
                    Delivery::Retry { after, reason } => {
                        self.stats.retries.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(local_only = true, %reason, records = end - start, "delivery failed; retrying");
                        self.sink_failed(&reason);
                        self.pause(after, None).await?;
                    }
                    Delivery::Hold { reason } => {
                        self.stats.retries.fetch_add(1, Ordering::Relaxed);
                        tracing::error!(local_only = true, %reason, records = end - start, "sink refuses the batch: check its URL, credentials and TLS settings; holding");
                        self.sink_failed(&reason);
                        self.pause(Some(self.config.backoff_max), None).await?;
                    }
                    // The start record goes there next, and says whether the batch is at fault.
                    Delivery::Unconfirmed { reason } => {
                        tracing::warn!(local_only = true, %reason, "a receiver that has taken nothing yet refused a batch; sending it the start record");
                        self.confirmed = false;
                    }
                    Delivery::Reject { reason } => {
                        self.sink_delivered();
                        if end - start == 1 {
                            self.reject(&records[start], &reason).await?;
                            self.rejects_in_a_row += 1;
                            if self.rejects_in_a_row >= self.config.probe_after_rejects {
                                tracing::warn!(
                                    local_only = true,
                                    "too many rejects in a row; probing the endpoint again"
                                );
                                self.confirmed = false;
                                self.rejects_in_a_row = 0;
                            }
                        } else {
                            let middle = start + (end - start) / 2;
                            ranges.push((middle, end));
                            ranges.push((start, middle));
                        }
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    /// Sends the start record alone until the endpoint accepts it. With `rx`, envelopes are
    /// taken in meanwhile until a batch is buffered.
    async fn probe(
        &mut self,
        mut rx: Option<&mut mpsc::Receiver<Envelope>>,
    ) -> Result<(), Stopped> {
        let (sink, limit, start) = (self.sink, self.config.attempt_timeout, self.start_record);
        let transport = self.config.transport;
        loop {
            let attempt = deliver_once(sink, limit, std::slice::from_ref(start), transport);
            match self.receiving(attempt, rx.as_deref_mut()).await? {
                Delivery::Delivered => {
                    self.confirmed = true;
                    self.backoff.reset();
                    self.sink_delivered();
                    self.stats.note_first_delivery();
                    return Ok(());
                }
                Delivery::Retry { after, reason } => {
                    tracing::warn!(local_only = true, %reason, "start record not delivered; retrying");
                    self.sink_failed(&reason);
                    self.pause(after, rx.as_deref_mut()).await?;
                }
                Delivery::Hold { reason }
                | Delivery::Reject { reason }
                | Delivery::Unconfirmed { reason } => {
                    tracing::error!(local_only = true, %reason, "endpoint refuses the agent's start record: check the sink's envelope, URL and credentials");
                    self.sink_failed(&reason);
                    self.pause(Some(self.config.backoff_max), rx.as_deref_mut())
                        .await?;
                }
            }
        }
    }

    async fn attempt(&mut self, batch: &[Record]) -> Result<Delivery, Stopped> {
        let (sink, limit, transport) = (
            self.sink,
            self.config.attempt_timeout,
            self.config.transport,
        );
        self.receiving(deliver_once(sink, limit, batch, transport), None)
            .await
    }

    /// Awaits `work`, taking envelopes from `rx` while the batch has room. At shutdown it
    /// takes no more and gives `work` up to `stop_grace` to finish, within what the stop has
    /// left, so a delivery already made still has its cursors stored, and a hung sink still
    /// stops in time.
    async fn receiving<T>(
        &mut self,
        work: impl Future<Output = T>,
        mut rx: Option<&mut mpsc::Receiver<Envelope>>,
    ) -> Result<T, Stopped> {
        let shutdown = self.shutdown.clone();
        let mut work = pin!(work);
        loop {
            let room = self.has_room() && !self.check_memory();
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    let by = (Instant::now() + self.config.stop_grace).min(self.stop_by());
                    return tokio::time::timeout_at(by, work)
                        .await
                        .map_err(|_| Stopped);
                }
                done = &mut work => return Ok(done),
                received = next_envelope(rx.as_deref_mut(), room) => match (received, rx.as_deref_mut()) {
                    (Some(envelope), Some(rx)) => self.accept(envelope, rx).await,
                    _ => rx = None,
                },
            }
        }
    }

    async fn reject(&mut self, record: &Record, reason: &str) -> Result<(), Stopped> {
        tracing::warn!(local_only = true, id = %record.id, %reason, "record rejected; writing it to the reject file");
        let mut failing = false;
        loop {
            match self.rejects.append(&[RejectEntry { reason, record }]).await {
                Ok(()) => {
                    if failing {
                        tracing::info!(path = %self.rejects.path().display(), "reject file written again; delivery resumes");
                    }
                    self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
                Err(e) => {
                    if !failing {
                        tracing::error!(path = %self.rejects.path().display(), error = %e, "cannot write the reject file; holding until it can");
                        failing = true;
                    }
                    self.rest().await?;
                }
            }
        }
    }

    /// Waits out the backoff before a failed local write is tried again.
    async fn rest(&mut self) -> Result<(), Stopped> {
        let pause = self.backoff.next(None);
        tokio::select! {
            biased;
            () = self.shutdown.cancelled() => Err(Stopped),
            () = tokio::time::sleep(pause) => Ok(()),
        }
    }

    /// Waits before the sink is tried again, or until it says it is ready.
    async fn pause(
        &mut self,
        after: Option<Duration>,
        rx: Option<&mut mpsc::Receiver<Envelope>>,
    ) -> Result<(), Stopped> {
        let (pause, sink) = (self.backoff.next(after), self.sink);
        let shutdown = self.shutdown.clone();
        // A pause delivers nothing, so it takes none of the stop grace.
        let wait = async move {
            tokio::select! {
                () = shutdown.cancelled() => Err(Stopped),
                () = tokio::time::sleep(pause) => Ok(()),
                () = sink.ready() => Ok(()),
            }
        };
        self.receiving(wait, rx).await?
    }

    /// Waits as a full-spool pause does, storing the cursors of the batches the spool syncs
    /// meanwhile, so a restart during a long outage reads again only what the spool lacks.
    /// True when an earlier batch was not kept: sending the held one after that would store
    /// its cursor past the lost batch.
    async fn hold_for_room(&mut self) -> Result<bool, Stopped> {
        let until = Instant::now() + self.backoff.next(Some(SPOOL_FULL_RECHECK));
        let shutdown = self.shutdown.clone();
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => return Err(Stopped),
                Some((id, status)) = next_report(self.spooling.as_mut()) => {
                    if let Some(spooling) = &mut self.spooling {
                        spooling.unsettled.note(id, status);
                    }
                    if self.settle().await {
                        return Ok(true);
                    }
                }
                () = tokio::time::sleep_until(until) => return Ok(false),
            }
        }
    }

    /// Stores `newer` cursors and their record numbers, with those an earlier write failed to
    /// store, then marks them all acknowledged. False when they were not stored.
    async fn commit(
        &mut self,
        newer: HashMap<StreamId, Cursor>,
        numbers: HashMap<StreamId, u64>,
    ) -> bool {
        if newer.is_empty() {
            return true;
        }
        let (mut cursors, mut sequences) = std::mem::take(&mut self.unstored);
        sequences.retain(|stream, _| newer.get(stream).is_none_or(|c| !c.is_forget()));
        cursors.extend(newer);
        sequences.extend(numbers);
        let _commit = self.acked.committing().await;
        let store = self.store.clone();
        let to_save = (cursors.clone(), sequences.clone());
        let stored =
            tokio::task::spawn_blocking(move || store.commit_sequenced(&to_save.0, &to_save.1))
                .await;
        let error = match stored {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(e.to_string()),
            Err(e) => Some(e.to_string()),
        };
        if let Some(error) = error {
            if !self.store_failing.swap(true, Ordering::Relaxed) {
                tracing::error!(%error, "cursors not stored; delivery carries on, and the streams replay from their last stored cursors if the agent stops before the store recovers");
            }
            self.unstored = (cursors, sequences);
            return false;
        }
        if self.store_failing.swap(false, Ordering::Relaxed) {
            tracing::info!(path = %self.store.dir().display(), "cursor store recovered; cursors are stored again");
        }

        let mut acked = self.acked.lock();
        for (stream, cursor) in cursors {
            self.starts.remove(&stream);
            if cursor.is_forget() {
                acked.remove(&stream);
                let is_spooled = (self.spooling.as_ref())
                    .is_some_and(|s| s.unsettled.holds(&stream) || s.waiting.contains(&stream));
                if !is_spooled && !self.pending.iter().any(|e| e.stream == stream) {
                    self.latest_start.remove(&stream);
                }
            } else {
                acked.insert(stream, cursor);
            }
        }
        true
    }
}

/// The next envelope, or nothing ever when there is no receiver or no room for it.
async fn next_envelope(rx: Option<&mut mpsc::Receiver<Envelope>>, room: bool) -> Option<Envelope> {
    match rx {
        Some(rx) if room => rx.recv().await,
        _ => std::future::pending().await,
    }
}

/// The next report from the spool, or nothing ever without one.
async fn next_report(spooling: Option<&mut Spooling<'_>>) -> Option<(u64, DeliveryStatus)> {
    match spooling {
        Some(spooling) => spooling.unsettled.next_report().await,
        None => std::future::pending().await,
    }
}

/// One delivery attempt, cut off at `limit`, its time recorded under `transport`.
async fn deliver_once(
    sink: &dyn Sink,
    limit: Duration,
    batch: &[Record],
    transport: &'static str,
) -> Delivery {
    deliver_by(sink, batch, Instant::now() + limit, transport).await
}

/// One delivery attempt, cut off at `deadline`, its time recorded under `transport`.
pub(crate) async fn deliver_by(
    sink: &dyn Sink,
    batch: &[Record],
    deadline: Instant,
    transport: &'static str,
) -> Delivery {
    let started = Instant::now();
    let delivery = tokio::time::timeout_at(deadline, sink.deliver(batch, deadline))
        .await
        .unwrap_or_else(|_| Delivery::Retry {
            after: None,
            reason: "delivery attempt timed out".into(),
        });
    crate::metrics::record_send(transport, started.elapsed());
    delivery
}

async fn sleep_until_opt(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// The bytes `record` takes in a request, estimated.
pub(crate) fn estimate_bytes(record: &Record) -> usize {
    struct Count(usize);
    impl Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(256);
    // A JSON value always serialises, and the counter takes every byte.
    let _ = serde_json::to_writer(&mut count, &record.event);
    if let Some(threat) = &record.threat {
        let _ = serde_json::to_writer(&mut count, threat);
    }
    let _ = serde_json::to_writer(&mut count, &record.tags);
    count.0
}

/// The longest wait a receiver's Retry-After can impose, so a receiver can't hold delivery for days.
const RETRY_AFTER_CEILING: Duration = Duration::from_secs(3600);

/// Doubling waits between a floor and a ceiling, or what the receiver asked for up to an hour.
#[derive(Debug, Clone)]
pub(crate) struct Backoff {
    min: Duration,
    max: Duration,
    current: Duration,
}

impl Backoff {
    pub(crate) const fn new(min: Duration, max: Duration) -> Self {
        Self {
            min,
            max,
            current: min,
        }
    }

    /// The next wait: [`asked_wait`] when the receiver named a time, else the grown backoff with
    /// jitter. A zero ask is no ask, so a receiver answering `Retry-After: 0` is not hammered.
    pub(crate) fn next(&mut self, asked: Option<Duration>) -> Duration {
        let pause = asked
            .filter(|d| !d.is_zero())
            .map_or_else(|| jittered(self.current), asked_wait);
        self.current = (self.current * 2).min(self.max);
        pause
    }

    /// The wait before restarting a source that ran for `ran`. A run longer than the ceiling
    /// was healthy, so the doubling starts again from the floor.
    pub(crate) fn after_run(&mut self, ran: Duration) -> Duration {
        if ran > self.max {
            self.reset();
        }
        self.next(None)
    }

    pub(crate) const fn reset(&mut self) {
        self.current = self.min;
    }

    /// The longest the next wait can be when the receiver names none.
    #[cfg(test)]
    pub(crate) const fn current(&self) -> Duration {
        self.current
    }
}

/// The wait for a receiver that asked for `asked`, taken as an hour at most: never less, and up
/// to a quarter more, so a fleet it turned away together does not come back together.
pub(crate) fn asked_wait(asked: Duration) -> Duration {
    let asked = asked.min(RETRY_AFTER_CEILING);
    asked + (jittered(asked / 2).saturating_sub(asked / 4))
}

/// A wait between half of `step` and all of it, so agents that failed together retry apart.
pub(crate) fn jittered(step: Duration) -> Duration {
    let half = step / 2;
    let spread = u64::try_from(half.as_nanos()).unwrap_or(u64::MAX);
    if spread == 0 {
        return step;
    }
    let roll = RandomState::new().hash_one(0_u8) % spread;
    half + Duration::from_nanos(roll)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cursor::Cursors;
    use crate::source::SourceError;
    use std::collections::HashSet;
    use std::sync::atomic::AtomicU32;
    use tokio::task::JoinHandle;

    /// Panics on its first start, then runs until shutdown.
    struct PanicsOnce {
        starts: AtomicU32,
    }

    impl Source for PanicsOnce {
        fn name(&self) -> &'static str {
            "panics-once"
        }

        fn owns(&self, _: &StreamId) -> bool {
            true
        }

        fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
            let first = self.starts.fetch_add(1, Ordering::Relaxed) == 0;
            tokio::spawn(async move {
                assert!(!first, "a record that panics its parser");
                ctx.shutdown.cancelled().await;
                Ok(())
            })
        }
    }

    /// A supervisor's share of a pipeline with no other sources and no batcher.
    fn supervisor(
        shutdown: &CancellationToken,
        config: &PipelineConfig,
        stats: &PipelineStats,
    ) -> Supervisor {
        stats
            .sources
            .set_waits(config.backoff_min, config.backoff_max);
        Supervisor {
            acked: StoredCursors::default(),
            out: mpsc::channel(1).0,
            shutdown: shutdown.clone(),
            restarts: watch::channel(0).1,
            stop_grace: config.stop_grace,
            registry: Arc::clone(&stats.sources),
        }
    }

    #[tokio::test]
    async fn a_source_that_panics_is_restarted_and_the_agent_keeps_running() {
        let source = Arc::new(PanicsOnce {
            starts: AtomicU32::new(0),
        });
        let stats = Arc::new(PipelineStats::default());
        let shutdown = CancellationToken::new();
        let config = PipelineConfig {
            backoff_min: Duration::from_millis(1),
            ..PipelineConfig::default()
        };
        let supervisor = tokio::spawn(supervise(
            source.clone(),
            supervisor(&shutdown, &config, &stats),
        ));
        let deadline = Instant::now() + Duration::from_secs(5);
        while source.starts.load(Ordering::Relaxed) < 2 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        shutdown.cancel();
        supervisor
            .await
            .expect("the supervisor itself never panics");
        assert_eq!(source.starts.load(Ordering::Relaxed), 2, "restarted once");
        assert_eq!(stats.sources.restarts(), 1);
        let counted = stats
            .sources
            .find("panics-once")
            .unwrap()
            .snapshot("panics-once");
        assert_eq!(counted.errors, 1);
        let text = counted.last_error.unwrap();
        assert!(
            text.starts_with("panicked: ") && text.contains("parser"),
            "{text}"
        );
    }

    /// Fails its first start with an error naming another source, then runs until shutdown.
    struct FailsOnce {
        starts: AtomicU32,
    }

    impl Source for FailsOnce {
        fn name(&self) -> &'static str {
            "fails-once"
        }

        fn owns(&self, _: &StreamId) -> bool {
            true
        }

        fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
            let first = self.starts.fetch_add(1, Ordering::Relaxed) == 0;
            tokio::spawn(async move {
                if first {
                    return Err(SourceError {
                        source_name: "child".into(),
                        message: "cannot reach the journal".into(),
                    });
                }
                ctx.shutdown.cancelled().await;
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn a_source_that_fails_has_its_error_counted_under_the_name_it_gave() {
        let source = Arc::new(FailsOnce {
            starts: AtomicU32::new(0),
        });
        let stats = Arc::new(PipelineStats::default());
        let shutdown = CancellationToken::new();
        let config = PipelineConfig {
            backoff_min: Duration::from_millis(1),
            ..PipelineConfig::default()
        };
        let supervisor = tokio::spawn(supervise(
            source.clone(),
            supervisor(&shutdown, &config, &stats),
        ));
        assert!(
            within_five_seconds(|| source.starts.load(Ordering::Relaxed) >= 2).await,
            "never restarted"
        );
        shutdown.cancel();
        supervisor.await.unwrap();
        let child = stats.sources.find("child").unwrap().snapshot("child");
        assert_eq!(child.errors, 1);
        assert_eq!(
            child.last_error.as_deref(),
            Some("cannot reach the journal")
        );
        assert!(stats.sources.find("fails-once").is_none());
    }

    /// Notes the cursors each start is given, then runs until it is stopped.
    struct NotesStarts {
        starts: Mutex<Vec<Cursors>>,
    }

    impl Source for NotesStarts {
        fn name(&self) -> &'static str {
            "notes-starts"
        }

        fn owns(&self, _: &StreamId) -> bool {
            true
        }

        fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
            self.starts.lock().unwrap().push(ctx.cursors);
            tokio::spawn(async move {
                ctx.shutdown.cancelled().await;
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn a_restart_starts_every_source_again_from_the_stored_cursors_at_once() {
        let source = Arc::new(NotesStarts {
            starts: Mutex::new(Vec::new()),
        });
        let stats = Arc::new(PipelineStats::default());
        let shutdown = CancellationToken::new();
        let (restart, restarts) = watch::channel(0_u64);
        let config = PipelineConfig {
            backoff_min: Duration::from_secs(60),
            ..PipelineConfig::default()
        };
        let shared = Supervisor {
            restarts,
            ..supervisor(&shutdown, &config, &stats)
        };
        let acked = shared.acked.clone();
        let supervisor = tokio::spawn(supervise(source.clone(), shared));
        assert!(within_five_seconds(|| source.starts.lock().unwrap().len() == 1).await);

        let stream = StreamId("s".into());
        let stored = Cursor(bytes::Bytes::from_static(b"at"));
        acked.lock().insert(stream.clone(), stored.clone());
        restart.send_modify(|n| *n += 1);
        assert!(
            within_five_seconds(|| source.starts.lock().unwrap().len() == 2).await,
            "not started again, or only after the 60 s backoff"
        );
        assert_eq!(source.starts.lock().unwrap()[1].get(&stream), Some(&stored));
        assert_eq!(stats.sources.restarts(), 0, "not a failure");

        shutdown.cancel();
        supervisor.await.unwrap();
    }

    #[tokio::test]
    async fn a_source_waiting_for_a_commit_is_not_started_once_the_agent_stops() {
        let source = Arc::new(NotesStarts {
            starts: Mutex::new(Vec::new()),
        });
        let stats = Arc::new(PipelineStats::default());
        let shutdown = CancellationToken::new();
        let shared = supervisor(&shutdown, &PipelineConfig::default(), &stats);
        let acked = shared.acked.clone();
        let commit = acked.committing().await;
        let supervisor = tokio::spawn(supervise(source.clone(), shared));
        tokio::task::yield_now().await;

        shutdown.cancel();
        drop(commit);
        supervisor.await.unwrap();
        assert!(source.starts.lock().unwrap().is_empty());
    }

    /// Sends three records collected 120, 119 and 118 seconds ago, then waits for shutdown.
    struct Old {
        base: OffsetDateTime,
    }

    impl Source for Old {
        fn name(&self) -> &'static str {
            "old"
        }

        fn owns(&self, _: &StreamId) -> bool {
            true
        }

        fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
            let base = self.base;
            tokio::spawn(async move {
                for i in 0..3_u8 {
                    let collected = base + Duration::from_secs(u64::from(i));
                    let envelope = Envelope {
                        stream: StreamId("old:1".into()),
                        record: Some(record("file", collected)),
                        cursor: Cursor(bytes::Bytes::copy_from_slice(&[i])),
                        start_no: ctx.start_no,
                    };
                    let _ = ctx.out.send(envelope).await;
                }
                ctx.shutdown.cancelled().await;
                Ok(())
            })
        }
    }

    fn record(kind: &str, collected: OffsetDateTime) -> Record {
        Record {
            id: format!("{kind}-{collected}"),
            time: None,
            collected,
            stamp: Interned::new(crate::record::Stamp {
                host: crate::record::Host {
                    id: None,
                    name: "h".into(),
                    os: "linux".into(),
                    via: None,
                },
                agent: crate::record::AgentInfo {
                    version: "0".into(),
                    id: "a".into(),
                },
                source: crate::record::SourceInfo {
                    kind: kind.into(),
                    name: "n".into(),
                },
            }),
            labels: Interned::default(),
            tags: crate::tags::Tags::default(),
            sequence: None,
            threat: None,
            event: serde_json::json!({ "message": "m" }),
        }
    }

    /// Takes the start record, and file records only once `open`.
    struct Gated {
        open: Arc<AtomicBool>,
    }

    impl Sink for Gated {
        fn deliver<'a>(
            &'a self,
            batch: &'a [Record],
            _: Instant,
        ) -> crate::sink::DeliveryFuture<'a> {
            let take = self.open.load(Ordering::Relaxed) || &*batch[0].stamp.source.kind == "agent";
            Box::pin(async move {
                if take {
                    Delivery::Delivered
                } else {
                    Delivery::Retry {
                        after: Some(Duration::from_millis(5)),
                        reason: "closed".into(),
                    }
                }
            })
        }
    }

    /// Polls `check` for up to five seconds.
    async fn within_five_seconds(mut check: impl FnMut() -> bool) -> bool {
        let until = Instant::now() + Duration::from_secs(5);
        while Instant::now() < until && !check() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        check()
    }

    #[tokio::test]
    async fn the_stats_name_the_oldest_unread_record_and_the_last_delivery() {
        let dir = tempfile::tempdir().unwrap();
        let base = OffsetDateTime::now_utc() - Duration::from_secs(120);
        let open = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(PipelineStats::default());
        let pipeline = Pipeline::new(
            vec![Arc::new(Old { base })],
            Arc::new(Gated {
                open: Arc::clone(&open),
            }),
            CursorStore::open(dir.path().join("cursors")).unwrap(),
            NdjsonFile::new(
                dir.path().join("rejects.ndjson"),
                crate::file_sink::Rotation {
                    max_bytes: u64::MAX,
                    keep: 1,
                },
            ),
            record("agent", base),
            PipelineConfig {
                max_wait: Duration::from_millis(10),
                backoff_min: Duration::from_millis(5),
                backoff_max: Duration::from_millis(10),
                ..PipelineConfig::default()
            },
            Arc::clone(&stats),
        );
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(pipeline.run(shutdown.clone()));

        assert!(
            within_five_seconds(|| stats.oldest_unread().is_some()).await,
            "nothing was read"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            stats.oldest_unread(),
            Some(base),
            "the oldest of the three, held in the batch being retried"
        );
        assert_eq!(stats.last_delivered(), None, "nothing was stored yet");

        open.store(true, Ordering::Relaxed);
        assert!(
            within_five_seconds(|| stats.last_delivered().is_some()).await,
            "the batch was never delivered"
        );
        assert!(
            within_five_seconds(|| stats.oldest_unread().is_none()).await,
            "nothing waits once the batch is stored"
        );
        assert_eq!(stats.snapshot().delivered, 3);

        shutdown.cancel();
        task.await.unwrap().unwrap();
    }

    /// Keeps the stored view it is given, sends a record at cursor `1`, and a second at `2` once
    /// `next` is notified.
    struct TwoRecords {
        stored: Arc<Mutex<Option<StoredCursors>>>,
        next: Arc<tokio::sync::Notify>,
    }

    impl Source for TwoRecords {
        fn name(&self) -> &'static str {
            "two"
        }

        fn owns(&self, _: &StreamId) -> bool {
            true
        }

        fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
            *self.stored.lock().unwrap() = Some(ctx.stored.clone());
            let next = Arc::clone(&self.next);
            tokio::spawn(async move {
                for n in [b"1", b"2"] {
                    if n == b"2" {
                        next.notified().await;
                    }
                    let envelope = Envelope {
                        stream: StreamId("two:1".into()),
                        record: Some(record("file", OffsetDateTime::now_utc())),
                        cursor: Cursor(bytes::Bytes::from_static(n)),
                        start_no: ctx.start_no,
                    };
                    let _ = ctx.out.send(envelope).await;
                }
                ctx.shutdown.cancelled().await;
                Ok(())
            })
        }
    }

    /// Log lines written on the test's thread, which a current-thread runtime runs tasks on.
    #[derive(Clone, Default)]
    struct Logged(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Logged {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Logged {
        fn holds(&self, text: &str) -> bool {
            String::from_utf8_lossy(&self.0.lock().unwrap()).contains(text)
        }
    }

    #[tokio::test]
    async fn starting_positions_waiting_together_are_stored_together_and_before_any_record() {
        let dir = tempfile::tempdir().unwrap();
        let cursors = dir.path().join("cursors");
        // (whether the store's writes fail, streams stored, envelopes left in the batch).
        for (blocked, stored, batched) in [(true, 0, 501), (false, 500, 2)] {
            let blocker = cursors.join("cursors.tmp");
            if blocked {
                std::fs::create_dir_all(&blocker).unwrap();
            } else {
                std::fs::remove_dir(&blocker).unwrap();
            }
            let pipeline = Pipeline::new(
                Vec::new(),
                Arc::new(Gated {
                    open: Arc::new(AtomicBool::new(true)),
                }),
                CursorStore::open(&cursors).unwrap(),
                NdjsonFile::new(
                    dir.path().join("rejects.ndjson"),
                    crate::file_sink::Rotation {
                        max_bytes: u64::MAX,
                        keep: 1,
                    },
                ),
                record("agent", OffsetDateTime::now_utc()),
                PipelineConfig::default(),
                Arc::new(PipelineStats::default()),
            );
            let mut batcher = Batcher::new(
                &pipeline,
                StoredCursors::default(),
                HashMap::new(),
                CancellationToken::new(),
                None,
            );
            let at = |stream: usize, cursor: &'static [u8], record| Envelope {
                stream: StreamId(format!("file:{stream}")),
                record,
                cursor: Cursor(bytes::Bytes::from_static(cursor)),
                start_no: 1,
            };
            let (tx, mut rx) = mpsc::channel(1024);
            for stream in 1..500 {
                tx.try_send(at(stream, b"start", None)).unwrap();
            }
            let read = record("file", OffsetDateTime::now_utc());
            tx.try_send(at(7, b"read", Some(read))).unwrap();
            tx.try_send(at(8, b"moved", None)).unwrap();

            batcher.accept(at(0, b"start", None), &mut rx).await;
            while let Ok(envelope) = rx.try_recv() {
                batcher.accept(envelope, &mut rx).await;
            }
            let held = CursorStore::open(&cursors).unwrap().load().unwrap();
            assert_eq!(held.len(), stored, "blocked: {blocked}");
            assert!(held.values().all(|c| &*c.0 == b"start"), "{blocked}");
            assert_eq!(batcher.pending.len(), batched, "blocked: {blocked}");
        }
    }

    /// A sink that always says it is ready, as a routed one does after its route changes.
    struct AlwaysReady;

    impl Sink for AlwaysReady {
        fn deliver<'a>(&'a self, _: &'a [Record], _: Instant) -> crate::sink::DeliveryFuture<'a> {
            Box::pin(async { Delivery::Delivered })
        }

        fn ready(&self) -> crate::sink::ReadyFuture<'_> {
            Box::pin(async {})
        }
    }

    /// A pipeline with no sources, its reject file at `rejects`.
    fn sourceless(dir: &std::path::Path, rejects: PathBuf, config: PipelineConfig) -> Pipeline {
        over(Arc::new(AlwaysReady), dir, rejects, config)
    }

    /// [`sourceless`] over `sink`.
    fn over(
        sink: Arc<dyn Sink>,
        dir: &std::path::Path,
        rejects: PathBuf,
        config: PipelineConfig,
    ) -> Pipeline {
        Pipeline::new(
            Vec::new(),
            sink,
            CursorStore::open(dir.join("cursors")).unwrap(),
            NdjsonFile::new(
                rejects,
                crate::file_sink::Rotation {
                    max_bytes: u64::MAX,
                    keep: 1,
                },
            ),
            record("agent", OffsetDateTime::now_utc()),
            config,
            Arc::new(PipelineStats::default()),
        )
    }

    fn batcher(pipeline: &Pipeline) -> Batcher<'_> {
        Batcher::new(
            pipeline,
            StoredCursors::default(),
            HashMap::new(),
            CancellationToken::new(),
            None,
        )
    }

    #[tokio::test]
    async fn filtered_records_wait_as_one_envelope_a_stream_and_still_move_its_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let drops = [crate::config::FilterSection::drop(
            r#"event.message == "m""#.to_owned(),
        )];
        let config = PipelineConfig {
            sink_filter: RecordFilter::new(&drops, false, Arc::new(|| {})).unwrap(),
            ..PipelineConfig::default()
        };
        let pipeline = sourceless(dir.path(), dir.path().join("rejects"), config);
        let mut batcher = batcher(&pipeline);
        let stream = |n: u32| StreamId(format!("file:{n}"));
        let mut kept = record("file", OffsetDateTime::now_utc());
        kept.event = serde_json::json!({ "message": "kept" });
        for i in 0..30_000_u32 {
            batcher.push(Envelope {
                stream: stream(i % 3),
                record: Some(if i == 4 {
                    kept.clone()
                } else {
                    record("file", OffsetDateTime::now_utc())
                }),
                cursor: Cursor(bytes::Bytes::copy_from_slice(&i.to_le_bytes())),
                start_no: 1,
            });
        }
        assert_eq!(batcher.pending.len(), 4, "3 streams, and one record kept");
        batcher.confirmed = true;
        assert!(batcher.flush().await.is_ok());
        let stored = CursorStore::open(dir.path().join("cursors"))
            .unwrap()
            .load()
            .unwrap();
        for n in 0..3 {
            let last = (29_997_u32 + n).to_le_bytes();
            assert_eq!(&stored[&stream(n)].0[..], last, "stream {n}");
        }
    }

    /// A node that rotates pod logs for months would hold a start for each file it ever read.
    #[tokio::test]
    async fn a_finished_stream_leaves_nothing_behind_unless_a_record_of_it_waits() {
        let dir = tempfile::tempdir().unwrap();
        let pipeline = sourceless(
            dir.path(),
            dir.path().join("rejects"),
            PipelineConfig::default(),
        );
        let mut batcher = batcher(&pipeline);
        batcher.confirmed = true;
        let stream = StreamId("file:rotated".to_owned());
        let read = |cursor: Cursor, start_no| Envelope {
            stream: stream.clone(),
            record: Some(record("file", OffsetDateTime::now_utc())),
            cursor,
            start_no,
        };
        batcher.push(read(Cursor(bytes::Bytes::from_static(b"end")), 2));
        batcher.push(read(Cursor::forget(), 2));
        assert!(batcher.flush().await.is_ok());
        assert!(batcher.latest_start.is_empty());

        batcher.push(read(Cursor(bytes::Bytes::from_static(b"new")), 3));
        let finished = HashMap::from([(stream.clone(), Cursor::forget())]);
        assert!(batcher.commit(finished, HashMap::new()).await);
        batcher.push(read(Cursor(bytes::Bytes::from_static(b"old")), 2));
        assert_eq!(
            batcher.pending.len(),
            1,
            "an older start's record is dropped"
        );
    }

    #[tokio::test]
    async fn a_stop_does_not_wait_for_a_spool_an_earlier_run_still_holds() {
        let dir = tempfile::tempdir().unwrap();
        let spool = SpoolConfig {
            dir: dir.path().join("spool"),
            max_bytes: 1 << 20,
            sync_interval: Duration::from_millis(20),
            segment_bytes: 16 << 10,
        };
        let config = PipelineConfig {
            attempt_timeout: Duration::from_mins(5),
            spool: Some(spool.clone()),
            ..PipelineConfig::default()
        };
        let sink = Arc::new(Gated {
            open: Arc::default(),
        });
        let pipeline = over(sink, dir.path(), dir.path().join("rejects"), config);
        let _held = Spool::open(&spool, || pipeline.sink_sender(Duration::ZERO))
            .await
            .unwrap();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let run = tokio::spawn(pipeline.run(shutdown));
        tokio::time::sleep(Duration::from_millis(100)).await;
        stop.cancel();
        let ended = tokio::time::timeout(Duration::from_secs(20), run).await;
        ended.expect("the stop waited").unwrap().unwrap();
    }

    /// Its cursor would be stored past the batch the spool lost, and a stop before that one is
    /// read again would lose it.
    #[tokio::test]
    async fn a_batch_held_for_a_full_spool_is_dropped_when_an_earlier_one_was_not_kept() {
        let dir = tempfile::tempdir().unwrap();
        let config = PipelineConfig {
            attempt_timeout: Duration::from_secs(1),
            ..PipelineConfig::default()
        };
        let shut = Arc::new(Gated {
            open: Arc::default(),
        });
        let pipeline = over(shut, dir.path(), dir.path().join("rejects"), config);
        let small = SpoolConfig {
            dir: dir.path().join("spool"),
            max_bytes: 64 << 10,
            sync_interval: Duration::from_millis(20),
            segment_bytes: 16 << 10,
        };
        let spool = Spool::open(&small, || pipeline.sink_sender(Duration::ZERO))
            .await
            .unwrap();
        // Hashes, which hardly compress.
        let noise = |n: u64| -> Vec<u64> {
            let hashed = |i: u64| RandomState::new().hash_one((n, i));
            (0..16).map(hashed).collect()
        };
        let batch: Vec<Record> = (0..20)
            .map(|n| Record {
                event: serde_json::json!({ "message": noise(n) }),
                ..record("file", OffsetDateTime::now_utc())
            })
            .collect();
        let encoded = crate::spool::encode(&batch);
        let mut filling = Unsettled::default();
        let mut sent = 0;
        while spool
            .send(&encoded, filling.piece(HashMap::new(), HashMap::new()).1)
            .await
            .is_ok()
        {
            sent += 1;
            assert!(sent < 1000, "the spool never filled");
        }

        pipeline.stats.sources.next_start();
        let (restart, restarts) = watch::channel(0_u64);
        let mut batcher = Batcher::new(
            &pipeline,
            StoredCursors::default(),
            HashMap::new(),
            CancellationToken::new(),
            Some(Spooling {
                spool: &spool,
                unsettled: Unsettled::default(),
                restart,
                floor: 0,
                waiting: HashSet::new(),
            }),
        );
        let at = |n: u8| {
            let cursor = Cursor(bytes::Bytes::copy_from_slice(&[n]));
            HashMap::from([(StreamId("file:1".into()), cursor)])
        };
        let spooling = batcher.spooling.as_mut().unwrap();
        // A piece dropped unreported is one the spool did not keep.
        drop(spooling.unsettled.piece(at(1), HashMap::new()));
        let held = batcher.spill(&batch, at(2), HashMap::new());
        let held = tokio::time::timeout(Duration::from_secs(60), held).await;
        assert!(matches!(held, Ok(Ok(()))), "the held batch is still tried");
        assert_eq!(*restarts.borrow(), 1, "the sources were not sent back");
        batcher.settle().await;
        let stored = CursorStore::open(dir.path().join("cursors")).unwrap();
        assert!(stored.load().unwrap().is_empty(), "a cursor passed it");
        drop(batcher);
        spool.close(Duration::from_secs(5)).await;
    }

    #[tokio::test]
    async fn a_batch_lost_as_the_agent_stops_is_read_at_the_next_start_and_none_after_it_is_stored()
    {
        let dir = tempfile::tempdir().unwrap();
        let config = || PipelineConfig {
            max_events: 1,
            ..PipelineConfig::default()
        };
        let rejects = dir.path().join("rejects");
        let pipeline = sourceless(dir.path(), rejects.clone(), config());
        let spool = SpoolConfig::left_over(dir.path().join("spool"));
        let spool = Spool::open(&spool, || pipeline.sink_sender(Duration::ZERO))
            .await
            .unwrap();
        let stream = StreamId("file:1".into());
        let cursor = |n: u8| Cursor(bytes::Bytes::copy_from_slice(&[n]));
        let at = |n: u8| HashMap::from([(stream.clone(), cursor(n))]);

        pipeline.stats.sources.next_start();
        // Whether the lost batch reports as the drain starts, or only as the last sync does.
        for reports_late in [false, true] {
            let shutdown = CancellationToken::new();
            let mut batcher = Batcher::new(
                &pipeline,
                StoredCursors::default(),
                HashMap::new(),
                shutdown.clone(),
                Some(Spooling {
                    spool: &spool,
                    unsettled: Unsettled::default(),
                    restart: watch::channel(0_u64).0,
                    floor: 0,
                    waiting: HashSet::new(),
                }),
            );
            let spooling = batcher.spooling.as_mut().unwrap();
            let (_, kept) = spooling.unsettled.piece(at(1), HashMap::new());
            kept.report(DeliveryStatus::Delivered);
            // A piece dropped unreported is one the spool did not keep.
            let mut lost = Some(spooling.unsettled.piece(at(2), HashMap::new()).1);
            if !reports_late {
                lost.take();
            }
            let (tx, mut rx) = mpsc::channel(8);
            for n in 3..6 {
                let read = Envelope {
                    stream: stream.clone(),
                    record: Some(record("file", OffsetDateTime::now_utc())),
                    cursor: cursor(n),
                    start_no: 1,
                };
                tx.try_send(read).unwrap();
            }
            shutdown.cancel();
            batcher.flush_at_stop(&mut rx).await;
            drop(lost);
            batcher.finish().await;
            let stored = CursorStore::open(dir.path().join("cursors")).unwrap();
            assert_eq!(
                stored.load().unwrap().get(&stream),
                Some(&cursor(1)),
                "reports late: {reports_late}"
            );
            if !reports_late {
                let sent = pipeline.stats.snapshot().delivered;
                assert_eq!(sent, 0, "a batch was sent after one was lost");
            }
        }
        spool.close(Duration::from_secs(5)).await;

        let source = Arc::new(NotesStarts {
            starts: Mutex::new(Vec::new()),
        });
        let next = Pipeline {
            sources: vec![source.clone()],
            ..sourceless(dir.path(), rejects, config())
        };
        let shutdown = CancellationToken::new();
        let running = tokio::spawn(next.run(shutdown.clone()));
        assert!(within_five_seconds(|| !source.starts.lock().unwrap().is_empty()).await);
        shutdown.cancel();
        running.await.unwrap().unwrap();
        let from = source.starts.lock().unwrap()[0].get(&stream).cloned();
        assert_eq!(from, Some(cursor(1)), "the next start skips the lost batch");
    }

    #[tokio::test]
    async fn cursors_a_failed_write_left_out_are_stored_with_the_next() {
        let dir = tempfile::tempdir().unwrap();
        let rejects = dir.path().join("rejects");
        let pipeline = sourceless(dir.path(), rejects, PipelineConfig::default());
        let mut batcher = batcher(&pipeline);
        let stream = |name: &str| StreamId(name.into());
        let at = |streams: &[(&str, &'static [u8])]| -> HashMap<StreamId, Cursor> {
            (streams.iter())
                .map(|(s, at)| (stream(s), Cursor(bytes::Bytes::from_static(at))))
                .collect()
        };
        let blocker = dir.path().join("cursors").join("cursors.tmp");
        std::fs::create_dir_all(&blocker).unwrap();
        let numbers = HashMap::from([(stream("quiet"), 4), (stream("busy"), 7)]);
        let failed = at(&[("quiet", b"q1"), ("busy", b"b1")]);
        assert!(!batcher.commit(failed, numbers).await, "it was written");

        std::fs::remove_dir(&blocker).unwrap();
        let numbers = HashMap::from([(stream("busy"), 8)]);
        assert!(batcher.commit(at(&[("busy", b"b2")]), numbers).await);
        let store = CursorStore::open(dir.path().join("cursors")).unwrap();
        assert_eq!(
            store.load().unwrap(),
            at(&[("quiet", b"q1"), ("busy", b"b2")])
        );
        assert_eq!(
            store.sequences().unwrap(),
            HashMap::from([(stream("quiet"), 4), (stream("busy"), 8)])
        );
    }

    #[tokio::test]
    async fn a_batch_the_spool_loses_leaves_each_new_stream_at_its_start() {
        let dir = tempfile::tempdir().unwrap();
        let rejects = dir.path().join("rejects");
        let pipeline = sourceless(dir.path(), rejects, PipelineConfig::default());
        let spool = SpoolConfig::left_over(dir.path().join("spool"));
        let spool = Spool::open(&spool, || pipeline.sink_sender(Duration::ZERO))
            .await
            .unwrap();
        let mut batcher = Batcher::new(
            &pipeline,
            StoredCursors::default(),
            HashMap::new(),
            CancellationToken::new(),
            Some(Spooling {
                spool: &spool,
                unsettled: Unsettled::default(),
                restart: watch::channel(0_u64).0,
                floor: 0,
                waiting: HashSet::new(),
            }),
        );
        let cursor = |at: &'static [u8]| Cursor(bytes::Bytes::from_static(at));
        let read = |name: &str, at: &'static [u8], record| Envelope {
            stream: StreamId(name.into()),
            record,
            cursor: cursor(at),
            start_no: 1,
        };
        let line = || Some(record("file", OffsetDateTime::now_utc()));
        let (_tx, mut rx) = mpsc::channel(1);
        for envelope in [
            read("settled", b"start", None),
            read("lost", b"start", None),
            read("lost", b"read", line()),
            // A record came first, so where the stream starts is not known.
            read("no-start", b"read", line()),
            read("no-start", b"filtered", None),
        ] {
            batcher.accept(envelope, &mut rx).await;
        }
        // A start is stored before anything after it leaves, so a kill here loses no line.
        let stored = CursorStore::open(dir.path().join("cursors")).unwrap();
        let starts = ["settled", "lost"].map(|name| (StreamId(name.into()), cursor(b"start")));
        assert_eq!(stored.load().unwrap(), HashMap::from(starts));
        let settled = HashMap::from([(StreamId("settled".into()), cursor(b"sent"))]);
        assert!(batcher.commit(settled, HashMap::new()).await);

        batcher.read_again(DeliveryStatus::Errored).await;
        let want = HashMap::from([
            (StreamId("settled".into()), cursor(b"sent")),
            (StreamId("lost".into()), cursor(b"start")),
        ]);
        assert_eq!(stored.load().unwrap(), want);
        drop(batcher);
        spool.close(Duration::from_secs(5)).await;
    }

    #[tokio::test]
    async fn a_start_the_store_failed_to_take_is_what_its_source_starts_again_from() {
        let dir = tempfile::tempdir().unwrap();
        // A folder where the store writes its temp file fails every commit.
        std::fs::create_dir_all(dir.path().join("cursors").join("cursors.tmp")).unwrap();
        let rejects = dir.path().join("rejects");
        let pipeline = sourceless(dir.path(), rejects, PipelineConfig::default());
        let mut batcher = batcher(&pipeline);
        let start = Envelope {
            stream: StreamId("file:1".into()),
            record: None,
            cursor: Cursor(bytes::Bytes::from_static(b"start")),
            start_no: 1,
        };
        let want = HashMap::from([(start.stream.clone(), start.cursor.clone())]);
        let (_tx, mut rx) = mpsc::channel(1);
        batcher.accept(start, &mut rx).await;
        assert!(pipeline.store.load().unwrap().is_empty(), "stored");
        assert_eq!(batcher.acked.matching(|_| true).await, want);
    }

    /// Room in the spool and a reject file that can be written have nothing to do with the sink,
    /// so a sink that says it is ready does not turn the wait for them into a spin.
    #[tokio::test(start_paused = true)]
    async fn a_wait_for_the_disk_is_waited_out_though_the_sink_is_ready() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a-file");
        std::fs::write(&file, b"where a folder is needed").unwrap();
        let config = PipelineConfig::default();
        let pipeline = sourceless(dir.path(), file.join("rejects"), config);
        let mut batcher = batcher(&pipeline);
        let started = Instant::now();
        assert!(matches!(batcher.hold_for_room().await, Ok(false)));
        assert!(started.elapsed() >= SPOOL_FULL_RECHECK);

        let refused = record("file", OffsetDateTime::now_utc());
        let written = batcher.reject(&refused, "refused");
        let waited = tokio::time::timeout(Duration::from_secs(60), written).await;
        assert!(waited.is_err(), "the reject file was written");
    }

    /// Sends one record at cursor `1` in its first start, then stops once `stop` is notified.
    /// Keeps the cursors each start is given.
    struct StopsOnce {
        starts: Arc<Mutex<Vec<Cursors>>>,
        stop: Arc<tokio::sync::Notify>,
    }

    impl Source for StopsOnce {
        fn name(&self) -> &'static str {
            "stops"
        }

        fn owns(&self, stream: &StreamId) -> bool {
            stream.0 == "stops:1"
        }

        fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
            let is_first = {
                let mut starts = self.starts.lock().unwrap();
                starts.push(ctx.cursors);
                starts.len() == 1
            };
            let stop = Arc::clone(&self.stop);
            tokio::spawn(async move {
                if is_first {
                    let envelope = Envelope {
                        stream: StreamId("stops:1".into()),
                        record: Some(record("file", OffsetDateTime::now_utc())),
                        cursor: Cursor(bytes::Bytes::from_static(b"1")),
                        start_no: ctx.start_no,
                    };
                    let _ = ctx.out.send(envelope).await;
                    stop.notified().await;
                } else {
                    ctx.shutdown.cancelled().await;
                }
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn a_source_restarted_during_a_commit_is_given_the_cursor_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let cursors = dir.path().join("cursors");
        let mut store = CursorStore::open(&cursors).unwrap();
        store.slow = Duration::from_millis(300);
        let (starts, stop) = (Arc::default(), Arc::new(tokio::sync::Notify::new()));
        let pipeline = Pipeline::new(
            vec![Arc::new(StopsOnce {
                starts: Arc::clone(&starts),
                stop: Arc::clone(&stop),
            })],
            Arc::new(Gated {
                open: Arc::new(AtomicBool::new(true)),
            }),
            store,
            NdjsonFile::new(
                dir.path().join("rejects.ndjson"),
                crate::file_sink::Rotation {
                    max_bytes: u64::MAX,
                    keep: 1,
                },
            ),
            record("agent", OffsetDateTime::now_utc()),
            PipelineConfig {
                max_wait: Duration::from_millis(10),
                backoff_min: Duration::from_millis(1),
                ..PipelineConfig::default()
            },
            Arc::default(),
        );
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(pipeline.run(shutdown.clone()));

        let on_disk = || {
            let mut all = CursorStore::open(&cursors).unwrap().load().unwrap();
            all.remove(&StreamId("stops:1".into()))
        };
        assert!(
            within_five_seconds(|| on_disk().is_some()).await,
            "the cursor was not stored"
        );
        stop.notify_one();
        assert!(
            within_five_seconds(|| starts.lock().unwrap().len() == 2).await,
            "not started again"
        );
        let given: Vec<Cursor> = starts.lock().unwrap()[1].values().cloned().collect();
        assert_eq!(given, [Cursor(bytes::Bytes::from_static(b"1"))]);

        shutdown.cancel();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn an_agent_with_nothing_to_read_logs_that_its_start_record_got_out() {
        let logged = Logged::default();
        let writer = logged.clone();
        let _logging = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish(),
        );
        let dir = tempfile::tempdir().unwrap();
        let stats = Arc::new(PipelineStats::default());
        let pipeline = Pipeline::new(
            Vec::new(),
            Arc::new(Gated {
                open: Arc::new(AtomicBool::new(false)),
            }),
            CursorStore::open(dir.path().join("cursors")).unwrap(),
            NdjsonFile::new(
                dir.path().join("rejects.ndjson"),
                crate::file_sink::Rotation {
                    max_bytes: u64::MAX,
                    keep: 1,
                },
            ),
            record("agent", OffsetDateTime::now_utc()),
            PipelineConfig::default(),
            Arc::clone(&stats),
        );
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(pipeline.run(shutdown.clone()));
        let said = "the first records since the start are delivered";
        assert!(within_five_seconds(|| logged.holds(said)).await);
        assert_eq!(
            stats.snapshot().delivered,
            0,
            "the start record isn't counted"
        );
        shutdown.cancel();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_cursor_the_store_failed_to_commit_never_shows_as_stored() {
        let logged = Logged::default();
        let writer = logged.clone();
        let _logging = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish(),
        );
        let dir = tempfile::tempdir().unwrap();
        let cursors = dir.path().join("cursors");
        // A folder where the store writes its temp file fails every commit.
        let blocker = cursors.join("cursors.tmp");
        std::fs::create_dir_all(&blocker).unwrap();
        let stats = Arc::new(PipelineStats::default());
        let (stored, next) = (Arc::default(), Arc::new(tokio::sync::Notify::new()));
        let pipeline = Pipeline::new(
            vec![Arc::new(TwoRecords {
                stored: Arc::clone(&stored),
                next: Arc::clone(&next),
            })],
            Arc::new(Gated {
                open: Arc::new(AtomicBool::new(true)),
            }),
            CursorStore::open(&cursors).unwrap(),
            NdjsonFile::new(
                dir.path().join("rejects.ndjson"),
                crate::file_sink::Rotation {
                    max_bytes: u64::MAX,
                    keep: 1,
                },
            ),
            record("agent", OffsetDateTime::now_utc()),
            PipelineConfig {
                max_wait: Duration::from_millis(10),
                ..PipelineConfig::default()
            },
            Arc::clone(&stats),
        );
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(pipeline.run(shutdown.clone()));
        let stream = StreamId("two:1".into());
        let view = || stored.lock().unwrap().clone().and_then(|s| s.get(&stream));

        assert!(
            within_five_seconds(|| stats.snapshot().delivered == 1).await,
            "the first record was not delivered"
        );
        assert!(
            within_five_seconds(|| logged.holds("cursors not stored")).await,
            "the commit did not fail"
        );
        assert_eq!(view(), None, "delivered but not stored");
        assert!(
            !CursorStore::open(&cursors)
                .unwrap()
                .load()
                .unwrap()
                .contains_key(&stream)
        );

        std::fs::remove_dir(&blocker).unwrap();
        next.notify_one();
        let at_two = Some(Cursor(bytes::Bytes::from_static(b"2")));
        assert!(
            within_five_seconds(|| view() == at_two).await,
            "a stored cursor shows once its commit succeeds"
        );

        shutdown.cancel();
        task.await.unwrap().unwrap();
    }

    /// A jittered wait lands between half of its step and all of it.
    fn in_band(wait: Duration, step_secs: u64) -> bool {
        let step = Duration::from_secs(step_secs);
        (step / 2..=step).contains(&wait)
    }

    fn millis(wait: Duration) -> u64 {
        u64::try_from(wait.as_millis()).unwrap()
    }

    #[test]
    fn backoff_doubles_to_its_ceiling_honours_the_receiver_and_resets() {
        let mut b = Backoff::new(Duration::from_secs(1), Duration::from_secs(5));
        for step in [1, 2, 4, 5, 5] {
            let wait = b.next(None);
            assert!(in_band(wait, step), "{wait:?} for a {step} s step");
        }
        // Never sooner than asked, and up to a quarter later.
        let asked = |wait: Duration, secs: u64| (secs * 1000..=secs * 1250).contains(&millis(wait));
        let wait = b.next(Some(Duration::from_secs(30)));
        assert!(
            asked(wait, 30),
            "Retry-After beyond the ceiling is honoured: {wait:?}"
        );
        let wait = b.next(Some(Duration::from_secs(u64::MAX)));
        assert!(
            asked(wait, 3600),
            "Retry-After past an hour waits an hour: {wait:?}"
        );
        b.reset();
        assert!(in_band(b.next(None), 1));
        assert!(in_band(b.next(None), 2));
        let wait = b.next(Some(Duration::from_secs(1)));
        assert!(
            asked(wait, 1),
            "a Retry-After shorter than the grown backoff is waited as asked: {wait:?}"
        );
        assert!(
            in_band(b.next(Some(Duration::ZERO)), 5),
            "Retry-After: 0 falls back to the grown backoff"
        );
    }

    #[test]
    fn a_source_that_ran_past_the_ceiling_restarts_from_the_floor() {
        let mut b = Backoff::new(Duration::from_secs(1), Duration::from_secs(5));
        for step in [1, 2, 4, 5] {
            assert!(
                in_band(b.after_run(Duration::from_secs(1)), step),
                "failures in a row still double"
            );
        }
        assert!(
            in_band(b.after_run(Duration::from_secs(6)), 1),
            "a run longer than the ceiling resets the doubling"
        );
        assert!(
            in_band(b.after_run(Duration::from_secs(5)), 2),
            "a run of exactly the ceiling does not"
        );
    }

    #[test]
    fn jitter_spreads_waits_across_the_band() {
        let waits: HashSet<Duration> = (0..50).map(|_| jittered(Duration::from_secs(4))).collect();
        assert!(waits.len() > 40, "only {} distinct waits", waits.len());
        assert!(waits.iter().all(|w| in_band(*w, 4)));
        let asked: HashSet<Duration> = (0..50)
            .map(|_| asked_wait(Duration::from_secs(4)))
            .collect();
        assert!(asked.len() > 40, "only {} distinct waits", asked.len());
        assert_eq!(jittered(Duration::ZERO), Duration::ZERO);
    }

    #[test]
    fn a_sink_that_keeps_failing_is_reported_at_the_limit_and_again_each_limit_after() {
        let (start, after) = (Instant::now(), Duration::from_secs(100));
        let at = |secs: u64| start + Duration::from_secs(secs);
        let mut down = SinkDown::default();
        // (seconds since the first failure, what failed() says)
        let attempts = [
            (0, None),
            (99, None),
            (100, Some(100)),
            (150, None),
            (199, None),
            (200, Some(200)),
        ];
        for (secs, want) in attempts {
            assert_eq!(
                down.failed(at(secs), after),
                want.map(Duration::from_secs),
                "at {secs}s"
            );
        }
        assert_eq!(down.recovered(at(230)), Some(Duration::from_secs(230)));
        assert_eq!(down.recovered(at(231)), None, "one recovery per outage");
        assert_eq!(
            down.failed(at(300), after),
            None,
            "a new outage starts again"
        );

        let mut quiet = SinkDown::default();
        assert_eq!(quiet.failed(at(0), after), None);
        assert_eq!(
            quiet.recovered(at(50)),
            None,
            "never said, so nothing to retract"
        );

        let mut off = SinkDown::default();
        assert_eq!(off.failed(at(0), Duration::ZERO), None);
        assert_eq!(off.failed(at(10_000), Duration::ZERO), None, "zero is off");
    }
}
