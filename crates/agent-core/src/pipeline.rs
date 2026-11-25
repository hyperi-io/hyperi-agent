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

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::hash::{BuildHasher, RandomState};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Serialize;
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::cursor::{Cursor, CursorError, CursorStore, Cursors, StreamId};
use crate::file_sink::NdjsonFile;
use crate::filter::RecordFilter;
use crate::memory::MemoryGate;
use crate::own_events::Kind;
use crate::record::{Labels, Record, Sequence};
use crate::sink::{Delivery, Sink};
use crate::source::{Envelope, Source, SourceCtx};
use crate::source_stats::{SourceRegistry, SourceStats};
use crate::tap::{Stage, Tap};

/// How long a stop gives the batch in hand, and then the sources, each.
pub const STOP_GRACE: Duration = Duration::from_secs(5);

/// How long the process may take, once the pipeline has stopped, to end blocking threads still
/// running. A read stuck on a dead mount never returns, and the process leaves it behind.
pub const EXIT_GRACE: Duration = Duration::from_secs(5);

/// The shortest stop a supervisor allows: the Windows service wait hint, and launchd's default
/// `ExitTimeOut`. systemd waits 90 s by default.
pub const STOP_LIMIT: Duration = Duration::from_secs(20);

const _: () = assert!(
    2 * STOP_GRACE.as_secs() + EXIT_GRACE.as_secs() <= STOP_LIMIT.as_secs(),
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
    pub labels: Labels,
    /// Stops reading while process memory is over its limit. None means no ceiling.
    pub memory: Option<Arc<MemoryGate>>,
    /// Where `hyperi-agent tap` viewers see records. None when the tap is off.
    pub tap: Option<Arc<Tap>>,
    /// The sink's filter rules, run on every record after its labels are stamped.
    pub sink_filter: Option<Arc<RecordFilter>>,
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
            labels: Labels::default(),
            memory: None,
            tap: None,
            sink_filter: None,
        }
    }
}

/// How often a paused pipeline checks memory again.
const MEMORY_RECHECK: Duration = Duration::from_secs(1);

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
    /// Records the sink stored.
    pub delivered: AtomicU64,
    /// Records written to the reject file.
    pub rejected: AtomicU64,
    /// Delivery attempts answered with a retry.
    pub retries: AtomicU64,
    /// Source restarts after a failure.
    pub restarts: AtomicU64,
    /// Times reading paused because memory reached its limit.
    pub memory_pauses: AtomicU64,
    /// Whether reading is paused for memory now.
    pub memory_paused: AtomicBool,
    /// What each source has read, dropped and failed on, by configured name.
    pub sources: Arc<SourceRegistry>,
    /// When the sink last stored a batch, in Unix nanoseconds. 0 until it has.
    last_delivered_nanos: AtomicI64,
    /// When the oldest record read and not yet delivered or rejected was collected, in Unix
    /// nanoseconds. 0 when none waits.
    oldest_unread_nanos: AtomicI64,
    /// Records the sink's filter rules dropped.
    filtered: AtomicU64,
}

/// A copy of [`PipelineStats`] at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct StatsSnapshot {
    /// Records the sink stored.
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
}

impl PipelineStats {
    /// Counts a record the sink's filter rules dropped.
    pub fn note_filtered(&self) {
        self.filtered.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts `records` as stored, and notes when.
    pub fn record_delivery(&self, records: u64) {
        self.delivered.fetch_add(records, Ordering::Relaxed);
        self.last_delivered_nanos
            .store(unix_nanos(OffsetDateTime::now_utc()), Ordering::Relaxed);
    }

    /// When the sink last stored a batch, or `None` before it has.
    #[must_use]
    pub fn last_delivered(&self) -> Option<OffsetDateTime> {
        from_unix_nanos(self.last_delivered_nanos.load(Ordering::Relaxed))
    }

    /// When the oldest record that is read but neither delivered nor rejected was collected,
    /// or `None` when nothing waits. A record held in a source's channel is not counted until
    /// the pipeline takes it, which it does as the batch has room.
    #[must_use]
    pub fn oldest_unread(&self) -> Option<OffsetDateTime> {
        from_unix_nanos(self.oldest_unread_nanos.load(Ordering::Relaxed))
    }

    /// The counts now.
    #[must_use]
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            delivered: self.delivered.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            retries: self.retries.load(Ordering::Relaxed),
            restarts: self.restarts.load(Ordering::Relaxed),
            memory_pauses: self.memory_pauses.load(Ordering::Relaxed),
            memory_paused: self.memory_paused.load(Ordering::Relaxed),
            filtered: self.filtered.load(Ordering::Relaxed),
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
        start_record.labels.clone_from(&config.labels);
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
        let acked = Arc::new(Mutex::new(self.store.load()?));
        let sequences = self.store.sequences()?;
        let (tx, mut rx) = mpsc::channel(self.config.channel_capacity.max(1));
        let start_counter = Arc::new(AtomicU32::new(0));

        let mut supervisors = JoinSet::new();
        for source in &self.sources {
            supervisors.spawn(supervise(
                Arc::clone(source),
                Arc::clone(&acked),
                tx.clone(),
                shutdown.clone(),
                Arc::clone(&start_counter),
                self.config.clone(),
                Arc::clone(&self.stats),
            ));
        }
        drop(tx);

        let mut batcher = Batcher::new(&self, Arc::clone(&acked), sequences, shutdown.clone());
        batcher.run(&mut rx).await;

        rx.close();
        let stopped = tokio::time::timeout(self.config.stop_grace, async {
            while supervisors.join_next().await.is_some() {}
        })
        .await;
        if stopped.is_err() {
            tracing::warn!("sources did not stop within the grace period; aborting them");
            supervisors.abort_all();
        }
        Ok(())
    }
}

/// Starts a source and restarts it from its acknowledged cursors until shutdown.
async fn supervise(
    source: Arc<dyn Source>,
    acked: Arc<Mutex<Cursors>>,
    out: mpsc::Sender<Envelope>,
    shutdown: CancellationToken,
    start_counter: Arc<AtomicU32>,
    config: PipelineConfig,
    stats: Arc<PipelineStats>,
) {
    let mut backoff = Backoff::new(config.backoff_min, config.backoff_max);
    loop {
        let cursors: Cursors = {
            let all = acked.lock().unwrap_or_else(PoisonError::into_inner);
            all.iter()
                .filter(|(stream, _)| source.owns(stream))
                .map(|(s, c)| (s.clone(), c.clone()))
                .collect()
        };
        let start_no = start_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let ctx = SourceCtx {
            cursors,
            out: out.clone(),
            shutdown: shutdown.clone(),
            start_no,
            registry: Arc::clone(&stats.sources),
        };
        let started = Instant::now();
        let outcome = source.spawn(ctx).await;
        let ran = started.elapsed();
        if shutdown.is_cancelled() {
            return;
        }
        stats.restarts.fetch_add(1, Ordering::Relaxed);
        match outcome {
            Ok(Ok(())) => {
                tracing::warn!(
                    source = source.name(),
                    "source stopped on its own; restarting"
                );
                note_error(&stats, source.name(), "stopped without being asked to");
            }
            Ok(Err(e)) => {
                tracing::error!(error = %e, "source failed; restarting");
                note_error(&stats, &e.source_name, &e.message);
            }
            Err(e) if e.is_panic() => {
                tracing::error!(source = source.name(), error = %e, "source panicked; restarting");
                note_error(&stats, source.name(), &format!("panicked: {e}"));
            }
            Err(e) => {
                tracing::error!(source = source.name(), error = %e, "source task ended abnormally; restarting");
                note_error(&stats, source.name(), &format!("ended abnormally: {e}"));
            }
        }
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = tokio::time::sleep(backoff.after_run(ran)) => {}
        }
    }
}

/// Counts a restart's cause against the source it came from, for the heartbeat.
fn note_error(stats: &PipelineStats, source: &str, text: &str) {
    stats.sources.source(source).note_error(text);
}

#[derive(Serialize)]
struct RejectEntry<'a> {
    reason: &'a str,
    record: &'a Record,
}

struct Batcher<'p> {
    sink: &'p dyn Sink,
    store: &'p CursorStore,
    rejects: &'p NdjsonFile,
    start_record: &'p Record,
    config: &'p PipelineConfig,
    stats: &'p PipelineStats,
    acked: Arc<Mutex<Cursors>>,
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
}

/// How long the sink has been failing, and when that was last said.
#[derive(Default)]
struct SinkDown {
    since: Option<Instant>,
    said: Option<Instant>,
}

impl SinkDown {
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
        acked: Arc<Mutex<Cursors>>,
        sequences: HashMap<StreamId, u64>,
        shutdown: CancellationToken,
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
            confirmed: false,
            rejects_in_a_row: 0,
            store_failing: AtomicBool::new(false),
            backoff: Backoff::new(config.backoff_min, config.backoff_max),
            memory_paused: false,
            sink_down: SinkDown::default(),
            owners: HashMap::new(),
        }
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

    /// Warns, as an event that ships once the sink is back, when the sink has been failing for
    /// longer than the configured time.
    fn sink_failed(&mut self, reason: &str) {
        if let Some(down) = self
            .sink_down
            .failed(Instant::now(), self.config.sink_failing_after)
        {
            tracing::warn!(
                agent_event = Kind::SinkFailing.name(),
                down_secs = down.as_secs(),
                reason,
                "the sink has been failing for {}s",
                down.as_secs()
            );
        }
    }

    fn sink_delivered(&mut self) {
        if let Some(down) = self.sink_down.recovered(Instant::now()) {
            tracing::info!(
                agent_event = Kind::SinkRecovered.name(),
                down_secs = down.as_secs(),
                "the sink works again after {}s",
                down.as_secs()
            );
        }
    }

    async fn run(&mut self, rx: &mut mpsc::Receiver<Envelope>) {
        self.publish_oldest();
        // The start record goes first, so the receiver sees every start and the envelope is
        // proven before anything can be rejected. Meanwhile new streams' starting positions
        // are stored and records are buffered up to one batch.
        if self.probe(Some(&mut *rx)).await.is_err() {
            return;
        }
        loop {
            let flush_at = self.first_at.map(|at| at + self.config.max_wait);
            let held = self.check_memory();
            tokio::select! {
                biased;
                () = self.shutdown.cancelled() => return,
                () = sleep_until_opt(flush_at) => {
                    if self.flush().await.is_err() {
                        return;
                    }
                }
                () = tokio::time::sleep(MEMORY_RECHECK), if held => {}
                received = rx.recv(), if !held => {
                    let Some(envelope) = received else { return };
                    self.accept(envelope).await;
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

    /// Stores a new stream's starting position at once, and adds anything else to the batch.
    async fn accept(&mut self, envelope: Envelope) {
        if let Some(record) = &envelope.record {
            self.left_channel(&record.source.name);
        }
        if self.is_start_marker(&envelope) {
            let stale = self
                .latest_start
                .get(&envelope.stream)
                .is_some_and(|latest| envelope.start_no < *latest);
            if stale {
                return;
            }
            let marker = HashMap::from([(envelope.stream.clone(), envelope.cursor.clone())]);
            if self.commit(marker, HashMap::new()).await {
                return;
            }
        }
        self.push(envelope);
    }

    /// A position with no record, for a stream that has no stored cursor and nothing waiting.
    fn is_start_marker(&self, envelope: &Envelope) -> bool {
        envelope.record.is_none()
            && !envelope.cursor.is_forget()
            && !self
                .acked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains_key(&envelope.stream)
            && !self.pending.iter().any(|e| e.stream == envelope.stream)
    }

    const fn has_room(&self) -> bool {
        self.pending_records < self.config.max_events && self.pending_bytes < self.config.max_bytes
    }

    /// Adds an envelope, dropping it or older ones when a stream's source has restarted.
    fn push(&mut self, mut envelope: Envelope) {
        if let Some(record) = &mut envelope.record {
            record.labels.clone_from(&self.config.labels);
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

    /// Resolves every record in the pending batch, then stores its cursors.
    async fn flush(&mut self) -> Result<(), Stopped> {
        let mut pending = std::mem::take(&mut self.pending);
        self.pending_records = 0;
        self.pending_bytes = 0;
        self.first_at = None;
        self.number(&mut pending);

        let records: Vec<Record> = pending.iter().filter_map(|e| e.record.clone()).collect();
        self.in_flight_oldest = records.iter().map(|r| unix_nanos(r.collected)).min();
        self.pending_oldest = None;
        self.publish_oldest();
        if !records.is_empty() {
            self.resolve(&records).await?;
        }
        self.in_flight_oldest = None;
        self.publish_oldest();

        let mut last: HashMap<StreamId, Cursor> = HashMap::new();
        for envelope in pending {
            last.insert(envelope.stream, envelope.cursor);
        }
        for stream in last.iter().filter(|(_, c)| c.is_forget()).map(|(s, _)| s) {
            self.sequences.remove(stream);
        }
        let sequences = last
            .keys()
            .filter_map(|s| self.sequences.get(s).map(|n| (s.clone(), *n)))
            .collect();
        self.commit(last, sequences).await;
        Ok(())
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
                    return Ok(());
                }
                Delivery::Retry { after, reason } => {
                    tracing::warn!(local_only = true, %reason, "start record not delivered; retrying");
                    self.sink_failed(&reason);
                    self.pause(after, rx.as_deref_mut()).await?;
                }
                Delivery::Hold { reason } | Delivery::Reject { reason } => {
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
    /// takes no more and gives `work` up to `stop_grace` to finish, so a delivery already
    /// made still has its cursors stored, and a hung sink still stops in time.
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
                    return tokio::time::timeout(self.config.stop_grace, work)
                        .await
                        .map_err(|_| Stopped);
                }
                done = &mut work => return Ok(done),
                received = next_envelope(rx.as_deref_mut(), room) => match received {
                    Some(envelope) => self.accept(envelope).await,
                    None => rx = None,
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
                    self.pause(None, None).await?;
                }
            }
        }
    }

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

    /// Stores `cursors` with the record numbers they stand at and records them as acknowledged.
    /// False when any was not stored.
    async fn commit(
        &self,
        cursors: HashMap<StreamId, Cursor>,
        sequences: HashMap<StreamId, u64>,
    ) -> bool {
        if cursors.is_empty() {
            return true;
        }
        let store = self.store.clone();
        let to_save = cursors.clone();
        let stored =
            tokio::task::spawn_blocking(move || store.commit_sequenced(&to_save, &sequences)).await;
        let failed: HashSet<StreamId> = match stored {
            Ok(Ok(())) => {
                if self.store_failing.swap(false, Ordering::Relaxed) {
                    tracing::info!(path = %self.store.dir().display(), "cursor store recovered; cursors are stored again");
                }
                HashSet::new()
            }
            Ok(Err(e)) => {
                if !self.store_failing.swap(true, Ordering::Relaxed) {
                    tracing::error!(error = %e, "cursors not stored; delivery carries on, and the streams replay from their last stored cursors if the agent stops before the store recovers");
                }
                cursors.keys().cloned().collect()
            }
            Err(_) => cursors.keys().cloned().collect(),
        };

        {
            let mut acked = self.acked.lock().unwrap_or_else(PoisonError::into_inner);
            for (stream, cursor) in cursors {
                if failed.contains(&stream) {
                    continue;
                }
                if cursor.is_forget() {
                    acked.remove(&stream);
                } else {
                    acked.insert(stream, cursor);
                }
            }
        }
        failed.is_empty()
    }
}

/// The next envelope, or nothing ever when there is no receiver or no room for it.
async fn next_envelope(rx: Option<&mut mpsc::Receiver<Envelope>>, room: bool) -> Option<Envelope> {
    match rx {
        Some(rx) if room => rx.recv().await,
        _ => std::future::pending().await,
    }
}

/// One delivery attempt, cut off at `limit`, its time recorded under `transport`.
async fn deliver_once(
    sink: &dyn Sink,
    limit: Duration,
    batch: &[Record],
    transport: &'static str,
) -> Delivery {
    let started = Instant::now();
    let deadline = started + limit;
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

fn estimate_bytes(record: &Record) -> usize {
    256 + record.event.to_string().len()
}

/// The longest wait a receiver's Retry-After can impose, so a receiver can't hold delivery for days.
const RETRY_AFTER_CEILING: Duration = Duration::from_secs(3600);

/// Doubling waits between a floor and a ceiling, or what the receiver asked for up to an hour.
#[derive(Debug, Clone)]
struct Backoff {
    min: Duration,
    max: Duration,
    current: Duration,
}

impl Backoff {
    const fn new(min: Duration, max: Duration) -> Self {
        Self {
            min,
            max,
            current: min,
        }
    }

    /// The next wait: `asked` when the receiver named a time, else the grown backoff with
    /// jitter. A zero ask is no ask, so a receiver answering `Retry-After: 0` is not hammered.
    fn next(&mut self, asked: Option<Duration>) -> Duration {
        let pause = asked
            .filter(|d| !d.is_zero())
            .map_or_else(|| jittered(self.current), |d| d.min(RETRY_AFTER_CEILING));
        self.current = (self.current * 2).min(self.max);
        pause
    }

    /// The wait before restarting a source that ran for `ran`. A run longer than the ceiling
    /// was healthy, so the doubling starts again from the floor.
    fn after_run(&mut self, ran: Duration) -> Duration {
        if ran > self.max {
            self.reset();
        }
        self.next(None)
    }

    const fn reset(&mut self) {
        self.current = self.min;
    }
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
    use crate::source::SourceError;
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
            Arc::new(Mutex::new(Cursors::default())),
            mpsc::channel(1).0,
            shutdown.clone(),
            Arc::new(AtomicU32::new(0)),
            config,
            stats.clone(),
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
        assert_eq!(stats.restarts.load(Ordering::Relaxed), 1);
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
            Arc::new(Mutex::new(Cursors::default())),
            mpsc::channel(1).0,
            shutdown.clone(),
            Arc::new(AtomicU32::new(0)),
            config,
            stats.clone(),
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
            labels: Labels::default(),
            sequence: None,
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
            let take = self.open.load(Ordering::Relaxed) || batch[0].source.kind == "agent";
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

    /// A jittered wait lands between half of its step and all of it.
    fn in_band(wait: Duration, step_secs: u64) -> bool {
        let step = Duration::from_secs(step_secs);
        (step / 2..=step).contains(&wait)
    }

    #[test]
    fn backoff_doubles_to_its_ceiling_honours_the_receiver_and_resets() {
        let mut b = Backoff::new(Duration::from_secs(1), Duration::from_secs(5));
        for step in [1, 2, 4, 5, 5] {
            let wait = b.next(None);
            assert!(in_band(wait, step), "{wait:?} for a {step} s step");
        }
        assert_eq!(
            b.next(Some(Duration::from_secs(30))).as_secs(),
            30,
            "Retry-After beyond the ceiling is honoured"
        );
        assert_eq!(
            b.next(Some(Duration::from_secs(u64::MAX))),
            RETRY_AFTER_CEILING,
            "Retry-After past an hour waits an hour"
        );
        b.reset();
        assert!(in_band(b.next(None), 1));
        assert!(in_band(b.next(None), 2));
        assert_eq!(
            b.next(Some(Duration::from_secs(1))).as_secs(),
            1,
            "a Retry-After shorter than the grown backoff is waited as asked"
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
