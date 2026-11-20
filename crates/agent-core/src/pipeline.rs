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

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Serialize;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::cursor::{Cursor, CursorError, CursorStore, Cursors, StreamId};
use crate::file_sink::NdjsonFile;
use crate::record::{Labels, Record};
use crate::sink::{Delivery, Sink};
use crate::source::{Envelope, Source, SourceCtx};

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
    /// Longest wait between attempts, and between restarts of a failing source.
    pub backoff_max: Duration,
    /// Rejected records in a row, with no delivery between, before the endpoint is probed again.
    pub probe_after_rejects: u32,
    /// How long shutdown waits for sources to stop.
    pub stop_grace: Duration,
    /// Stamped on every record, the start record included.
    pub labels: Labels,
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
            stop_grace: Duration::from_secs(5),
            labels: Labels::default(),
        }
    }
}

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
}

impl PipelineStats {
    /// The counts now.
    #[must_use]
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            delivered: self.delivered.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            retries: self.retries.load(Ordering::Relaxed),
            restarts: self.restarts.load(Ordering::Relaxed),
        }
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

    /// Runs until `shutdown` is cancelled.
    ///
    /// # Errors
    ///
    /// Returns [`PipelineError::Cursors`] when the stored cursors cannot be read at start.
    pub async fn run(self, shutdown: CancellationToken) -> Result<(), PipelineError> {
        let acked = Arc::new(Mutex::new(self.store.load()?));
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

        let mut batcher = Batcher::new(&self, Arc::clone(&acked), shutdown.clone());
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
        };
        let outcome = source.spawn(ctx).await;
        if shutdown.is_cancelled() {
            return;
        }
        stats.restarts.fetch_add(1, Ordering::Relaxed);
        match outcome {
            Ok(Ok(())) => tracing::warn!(
                source = source.name(),
                "source stopped on its own; restarting"
            ),
            Ok(Err(e)) => tracing::error!(error = %e, "source failed; restarting"),
            Err(e) => {
                tracing::error!(source = source.name(), error = %e, "source task ended abnormally; restarting");
            }
        }
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = tokio::time::sleep(backoff.next(None)) => {}
        }
    }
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
    shutdown: CancellationToken,
    pending: Vec<Envelope>,
    pending_bytes: usize,
    pending_records: usize,
    first_at: Option<Instant>,
    latest_start: HashMap<StreamId, u32>,
    confirmed: bool,
    rejects_in_a_row: u32,
    backoff: Backoff,
}

/// Delivery stopped because the pipeline is shutting down.
struct Stopped;

impl<'p> Batcher<'p> {
    fn new(
        pipeline: &'p Pipeline,
        acked: Arc<Mutex<Cursors>>,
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
            shutdown,
            pending: Vec::new(),
            pending_bytes: 0,
            pending_records: 0,
            first_at: None,
            latest_start: HashMap::new(),
            confirmed: false,
            rejects_in_a_row: 0,
            backoff: Backoff::new(config.backoff_min, config.backoff_max),
        }
    }

    async fn run(&mut self, rx: &mut mpsc::Receiver<Envelope>) {
        // The start record goes first, so the receiver sees every start and the envelope is
        // proven before anything can be rejected. Sources wait on the full channel meanwhile.
        if self.probe().await.is_err() {
            return;
        }
        loop {
            let flush_at = self.first_at.map(|at| at + self.config.max_wait);
            tokio::select! {
                biased;
                () = self.shutdown.cancelled() => return,
                () = sleep_until_opt(flush_at) => {
                    if self.flush().await.is_err() {
                        return;
                    }
                }
                received = rx.recv() => {
                    let Some(envelope) = received else { return };
                    self.push(envelope);
                    let full = self.pending_records >= self.config.max_events
                        || self.pending_bytes >= self.config.max_bytes;
                    if full && self.flush().await.is_err() {
                        return;
                    }
                }
            }
        }
    }

    /// Adds an envelope, dropping it or older ones when a stream's source has restarted.
    fn push(&mut self, mut envelope: Envelope) {
        if let Some(record) = &mut envelope.record {
            record.labels.clone_from(&self.config.labels);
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
        }
        self.first_at.get_or_insert_with(Instant::now);
        self.pending.push(envelope);
    }

    fn recount(&mut self) {
        let records = self.pending.iter().filter_map(|e| e.record.as_ref());
        self.pending_records = records.clone().count();
        self.pending_bytes = records.map(estimate_bytes).sum();
    }

    /// Resolves every record in the pending batch, then stores its cursors.
    async fn flush(&mut self) -> Result<(), Stopped> {
        let pending = std::mem::take(&mut self.pending);
        self.pending_records = 0;
        self.pending_bytes = 0;
        self.first_at = None;

        let records: Vec<Record> = pending.iter().filter_map(|e| e.record.clone()).collect();
        if !records.is_empty() {
            self.resolve(&records).await?;
        }

        let mut last: HashMap<StreamId, Cursor> = HashMap::new();
        for envelope in pending {
            last.insert(envelope.stream, envelope.cursor);
        }
        self.commit(last).await;
        Ok(())
    }

    /// Delivers `records`, narrowing a rejected batch down to the record at fault.
    async fn resolve(&mut self, records: &[Record]) -> Result<(), Stopped> {
        let mut ranges = vec![(0, records.len())];
        while let Some((start, end)) = ranges.pop() {
            loop {
                if !self.confirmed {
                    self.probe().await?;
                }
                match self.attempt(&records[start..end]).await {
                    Delivery::Delivered => {
                        self.stats
                            .delivered
                            .fetch_add((end - start) as u64, Ordering::Relaxed);
                        self.rejects_in_a_row = 0;
                        self.backoff.reset();
                        break;
                    }
                    Delivery::Retry { after, reason } => {
                        self.stats.retries.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(%reason, records = end - start, "delivery failed; retrying");
                        self.wait(after).await?;
                    }
                    Delivery::Reject { reason } => {
                        self.rejects_in_a_row += 1;
                        if self.rejects_in_a_row > self.config.probe_after_rejects {
                            tracing::warn!("too many rejects in a row; probing the endpoint again");
                            self.confirmed = false;
                            self.rejects_in_a_row = 0;
                        } else if end - start == 1 {
                            self.reject(&records[start], &reason).await?;
                            break;
                        } else {
                            let middle = start + (end - start) / 2;
                            ranges.push((middle, end));
                            ranges.push((start, middle));
                            break;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Sends the start record alone until the endpoint accepts it.
    async fn probe(&mut self) -> Result<(), Stopped> {
        loop {
            match self.attempt(std::slice::from_ref(self.start_record)).await {
                Delivery::Delivered => {
                    self.confirmed = true;
                    self.backoff.reset();
                    return Ok(());
                }
                Delivery::Retry { after, reason } => {
                    tracing::warn!(%reason, "start record not delivered; retrying");
                    self.wait(after).await?;
                }
                Delivery::Reject { reason } => {
                    tracing::error!(%reason, "endpoint refuses the agent's start record: check the sink's envelope, URL and credentials");
                    self.wait(Some(self.config.backoff_max)).await?;
                }
            }
        }
    }

    async fn attempt(&self, batch: &[Record]) -> Delivery {
        let deadline = Instant::now() + self.config.attempt_timeout;
        tokio::time::timeout_at(deadline, self.sink.deliver(batch, deadline))
            .await
            .unwrap_or_else(|_| Delivery::Retry {
                after: None,
                reason: "delivery attempt timed out".into(),
            })
    }

    async fn reject(&mut self, record: &Record, reason: &str) -> Result<(), Stopped> {
        tracing::warn!(id = %record.id, %reason, "record rejected; writing it to the reject file");
        loop {
            match self.rejects.append(&[RejectEntry { reason, record }]).await {
                Ok(()) => {
                    self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
                Err(e) => {
                    tracing::error!(path = %self.rejects.path().display(), error = %e, "cannot write the reject file; holding");
                    self.wait(None).await?;
                }
            }
        }
    }

    async fn wait(&mut self, after: Option<Duration>) -> Result<(), Stopped> {
        let pause = self.backoff.next(after);
        tokio::select! {
            () = self.shutdown.cancelled() => Err(Stopped),
            () = tokio::time::sleep(pause) => Ok(()),
        }
    }

    async fn commit(&self, cursors: HashMap<StreamId, Cursor>) {
        if cursors.is_empty() {
            return;
        }
        let store = self.store.clone();
        let to_save = cursors.clone();
        let failed: HashSet<StreamId> = tokio::task::spawn_blocking(move || {
            let mut failed = HashSet::new();
            for (stream, cursor) in &to_save {
                let stored = if cursor.is_forget() {
                    store.remove(stream)
                } else {
                    store.save(stream, cursor)
                };
                if let Err(e) = stored {
                    tracing::error!(error = %e, "cursor not stored; the stream replays from its last stored cursor");
                    failed.insert(stream.clone());
                }
            }
            failed
        })
        .await
        .unwrap_or_default();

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

/// Doubling waits between a floor and a ceiling, raised to what the receiver asked for.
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

    fn next(&mut self, asked: Option<Duration>) -> Duration {
        let pause = self
            .current
            .max(asked.unwrap_or_default())
            .min(self.max.max(asked.unwrap_or_default()));
        self.current = (self.current * 2).min(self.max);
        pause
    }

    const fn reset(&mut self) {
        self.current = self.min;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_to_its_ceiling_honours_the_receiver_and_resets() {
        let mut b = Backoff::new(Duration::from_secs(1), Duration::from_secs(5));
        let waits: Vec<u64> = (0..5).map(|_| b.next(None).as_secs()).collect();
        assert_eq!(waits, vec![1, 2, 4, 5, 5]);
        assert_eq!(
            b.next(Some(Duration::from_secs(30))).as_secs(),
            30,
            "Retry-After beyond the ceiling is honoured"
        );
        b.reset();
        assert_eq!(b.next(None).as_secs(), 1);
    }
}
