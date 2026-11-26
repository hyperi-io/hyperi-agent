// Project:   hyperi-agent
// File:      crates/agent-core/src/spool.rs
// Purpose:   Holds batches on disk in scalo's tiered-sink spool while the sink fails
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Holds batches on disk in scalo's tiered-sink spool while the sink fails, so the sources
//! keep reading.
//!
//! The spool wraps the configured sink in strict FIFO order. A batch goes straight to the sink
//! while the spool is empty, and behind it on disk otherwise. Its piece reports `Delivered` once
//! the sink took it or a sync covers its spilled entry, and only then do its cursors move.
//! Rejected records are narrowed out and written to the reject file on the way to the sink,
//! whether the batch came from the pipeline or the spool's drain.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use scalo::tiered_sink::{OrderingMode, TieredSink, TieredSinkConfig, TieredSinkError, WhenFull};
use scalo::transport::{
    BatchFinalizer, DeliveryGuarantee, DeliveryStatus, PayloadFormat, PieceFinalizer,
    Record as SpoolRecord, RecordMeta, SendResult, TransportBase, TransportResult, TransportSender,
};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::cursor::{Cursor, StreamId};
use crate::file_sink::NdjsonFile;
use crate::pipeline::{PipelineStats, RejectEntry, SinkDown, deliver_by};
use crate::record::Record;
use crate::sink::{Delivery, Sink};

/// Bytes a segment file holds before the next starts. A segment is deleted once every
/// record in it is delivered.
pub const SEGMENT_BYTES: u64 = 16 << 20;

/// How often the heartbeat's spool counts are refreshed.
const GAUGE_EVERY: Duration = Duration::from_secs(1);

/// How long past one send's limit an open waits for an earlier drain to let go of the spool.
const LOCK_WAIT: Duration = Duration::from_secs(1);

/// How often a locked spool is tried again.
const LOCK_RETRY: Duration = Duration::from_millis(100);

/// Where the spool lives and how much it may hold.
#[derive(Debug, Clone)]
pub struct SpoolConfig {
    /// The spool's own folder.
    pub dir: PathBuf,
    /// Most bytes its files take on disk, one segment of read records included.
    pub max_bytes: u64,
    /// How often it is synced to disk. A spilled batch's cursors move once a sync covers it.
    pub sync_interval: Duration,
    /// Bytes per segment file.
    pub segment_bytes: u64,
}

/// What the spool's sender takes from the pipeline.
pub(crate) struct SenderParts {
    pub sink: Arc<dyn Sink>,
    pub start_record: Record,
    pub rejects: NdjsonFile,
    pub stats: Arc<PipelineStats>,
    pub transport: &'static str,
    pub attempt_timeout: Duration,
    pub backoff_max: Duration,
    pub probe_after_rejects: u32,
    pub sink_failing_after: Duration,
}

/// The agent's sink as scalo's tiered sink sees it.
///
/// It sends the start record before anything else after each start, and again after
/// `probe_after_rejects` rejects in a row, as the pipeline does without a spool.
pub(crate) struct SinkSender {
    parts: SenderParts,
    state: Mutex<SenderState>,
}

#[derive(Default)]
struct SenderState {
    /// The endpoint took the start record, so a record it refuses is the record's fault.
    confirmed: bool,
    rejects_in_a_row: u32,
    sink_down: SinkDown,
}

impl SinkSender {
    pub(crate) fn new(parts: SenderParts) -> Self {
        Self {
            parts,
            state: Mutex::new(SenderState::default()),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, SenderState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn attempt(&self, batch: &[Record], deadline: Instant) -> Delivery {
        deliver_by(
            self.parts.sink.as_ref(),
            batch,
            deadline,
            self.parts.transport,
        )
        .await
    }

    /// Sends the start record unless the endpoint has taken it. `None` once it has.
    async fn probe(&self, deadline: Instant) -> Option<SendResult> {
        if self.state().confirmed {
            return None;
        }
        let start = std::slice::from_ref(&self.parts.start_record);
        match self.attempt(start, deadline).await {
            Delivery::Delivered => {
                let mut state = self.state();
                state.confirmed = true;
                state.sink_down.note_delivered();
                None
            }
            Delivery::Retry { after, reason } => {
                tracing::warn!(local_only = true, %reason, "start record not delivered; the spool holds the records");
                Some(self.failed(after, &reason))
            }
            Delivery::Hold { reason } | Delivery::Reject { reason } => {
                tracing::error!(local_only = true, %reason, "endpoint refuses the agent's start record: check the sink's envelope, URL and credentials");
                Some(self.failed(None, &reason))
            }
        }
    }

    fn failed(&self, after: Option<Duration>, reason: &str) -> SendResult {
        self.state()
            .sink_down
            .note_failed(self.parts.sink_failing_after, reason);
        after
            .filter(|d| !d.is_zero())
            .map_or(SendResult::Backpressured, SendResult::RetryAfter)
    }

    /// Delivers `batch`, narrowing a rejected one down to the records at fault and writing
    /// those to the reject file. Any other failure answers for the whole batch, so records
    /// already delivered may be sent again.
    async fn resolve(&self, batch: &[Record], deadline: Instant) -> SendResult {
        if let Some(failed) = self.probe(deadline).await {
            return failed;
        }
        let mut ranges = vec![(0, batch.len())];
        while let Some((start, end)) = ranges.pop() {
            match self.attempt(&batch[start..end], deadline).await {
                Delivery::Delivered => {
                    self.parts.stats.record_delivery((end - start) as u64);
                    let mut state = self.state();
                    state.rejects_in_a_row = 0;
                    state.sink_down.note_delivered();
                }
                Delivery::Retry { after, reason } => {
                    self.parts.stats.note_retry();
                    tracing::warn!(local_only = true, %reason, records = end - start, "delivery failed; the spool holds the records");
                    return self.failed(after, &reason);
                }
                Delivery::Hold { reason } => {
                    self.parts.stats.note_retry();
                    tracing::error!(local_only = true, %reason, records = end - start, "sink refuses the batch: check its URL, credentials and TLS settings; the spool holds the records");
                    return self.failed(None, &reason);
                }
                Delivery::Reject { reason } => {
                    self.state().sink_down.note_delivered();
                    if end - start > 1 {
                        let middle = start + (end - start) / 2;
                        ranges.push((middle, end));
                        ranges.push((start, middle));
                        continue;
                    }
                    if !self.reject(&batch[start], &reason).await {
                        return SendResult::Backpressured;
                    }
                    if self.too_many_rejects()
                        && !ranges.is_empty()
                        && let Some(failed) = self.probe(deadline).await
                    {
                        return failed;
                    }
                }
            }
        }
        SendResult::Ok
    }

    /// Counts a reject. True when there have been `probe_after_rejects` in a row, and the
    /// endpoint must take the start record again before the next one counts.
    fn too_many_rejects(&self) -> bool {
        let mut state = self.state();
        state.rejects_in_a_row += 1;
        if state.rejects_in_a_row < self.parts.probe_after_rejects {
            return false;
        }
        tracing::warn!(
            local_only = true,
            "too many rejects in a row; probing the endpoint again"
        );
        state.rejects_in_a_row = 0;
        state.confirmed = false;
        true
    }

    /// Writes `record` to the reject file. False when the file cannot be written, and the
    /// record stays with its batch.
    async fn reject(&self, record: &Record, reason: &str) -> bool {
        tracing::warn!(local_only = true, id = %record.id, %reason, "record rejected; writing it to the reject file");
        match self
            .parts
            .rejects
            .append(&[RejectEntry { reason, record }])
            .await
        {
            Ok(()) => {
                self.parts.stats.rejected.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(e) => {
                tracing::error!(path = %self.parts.rejects.path().display(), error = %e, "cannot write the reject file; the spool holds the record");
                false
            }
        }
    }
}

impl TransportBase for SinkSender {
    fn close(&self) -> impl Future<Output = TransportResult<()>> + Send {
        std::future::ready(Ok(()))
    }

    fn is_healthy(&self) -> bool {
        true
    }

    fn name(&self) -> &'static str {
        self.parts.transport
    }

    /// The least the agent's sinks promise: syslog and the file sink answer once written.
    fn delivery_guarantee(&self) -> DeliveryGuarantee {
        DeliveryGuarantee::Written
    }
}

impl TransportSender for SinkSender {
    async fn send(&self, destination: &str, payload: bytes::Bytes) -> SendResult {
        let record = SpoolRecord {
            payload,
            key: (!destination.is_empty()).then(|| destination.into()),
            headers: Vec::new(),
            metadata: json_meta(),
        };
        self.send_batch(std::slice::from_ref(&record)).await
    }

    async fn send_batch(&self, records: &[SpoolRecord]) -> SendResult {
        let deadline = std::time::Instant::now() + self.parts.attempt_timeout;
        self.send_batch_by(records, deadline).await
    }

    async fn send_batch_by(
        &self,
        records: &[SpoolRecord],
        deadline: std::time::Instant,
    ) -> SendResult {
        let batch = decode(records);
        if batch.is_empty() {
            return SendResult::Ok;
        }
        self.resolve(&batch, Instant::from_std(deadline)).await
    }
}

const fn json_meta() -> RecordMeta {
    RecordMeta {
        timestamp_ms: None,
        format: PayloadFormat::Json,
    }
}

/// `records` as the spool stores them, one JSON record each. A record that does not
/// serialise is logged and left out.
pub(crate) fn encode(records: &[Record]) -> Vec<SpoolRecord> {
    records
        .iter()
        .filter_map(|record| match serde_json::to_vec(record) {
            Ok(payload) => Some(SpoolRecord {
                payload: payload.into(),
                key: None,
                headers: Vec::new(),
                metadata: json_meta(),
            }),
            Err(e) => {
                tracing::error!(id = %record.id, error = %e, "record not serialisable for the spool; dropped");
                None
            }
        })
        .collect()
}

/// The agent's records in `records`. One the spool cannot give back is logged and left out.
fn decode(records: &[SpoolRecord]) -> Vec<Record> {
    records
        .iter()
        .filter_map(|r| match serde_json::from_slice::<Record>(&r.payload) {
            Ok(record) => Some(record),
            Err(e) => {
                tracing::error!(bytes = r.payload.len(), error = %e, "a spooled record could not be read; dropped");
                None
            }
        })
        .collect()
}

/// scalo's tiered sink over the agent's sink, and the task that copies its counts into the
/// pipeline's stats for the heartbeat.
pub(crate) struct Spool {
    tiered: Arc<TieredSink<SinkSender>>,
    gauge: tokio::task::JoinHandle<()>,
    stop_gauge: CancellationToken,
    stats: Arc<PipelineStats>,
}

impl Spool {
    /// Opens the spool in `config.dir`, replaying what an earlier run left there. A spool
    /// still locked is tried again until an earlier pipeline's drain has had a send's time to
    /// let go of it.
    pub(crate) async fn open(
        config: &SpoolConfig,
        sender: impl Fn() -> SinkSender,
    ) -> Result<Self, TieredSinkError> {
        let first = sender();
        let stats = Arc::clone(&first.parts.stats);
        let timeout = first.parts.attempt_timeout;
        let mut settings = TieredSinkConfig::new(config.dir.clone());
        settings.ordering = OrderingMode::StrictFifo;
        settings.when_full = WhenFull::Block;
        settings.max_spool_bytes = Some(config.max_bytes);
        settings.segment_bytes = config.segment_bytes;
        settings.sync_interval_ms =
            u64::try_from(config.sync_interval.as_millis()).unwrap_or(u64::MAX);
        settings.send_timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        // A failing sink is tried again after the pipeline's longest backoff, at most scalo's
        // default, and never sooner than a send can take.
        let reset = first
            .parts
            .backoff_max
            .min(Duration::from_millis(settings.circuit_reset_timeout_ms))
            .max(timeout);
        settings.circuit_reset_timeout_ms = u64::try_from(reset.as_millis()).unwrap_or(u64::MAX);
        let until = Instant::now() + timeout + LOCK_WAIT;
        let mut next = Some(first);
        let tiered = loop {
            let sender = next.take().unwrap_or_else(&sender);
            match TieredSink::new(sender, settings.clone()).await {
                Ok(opened) => break Arc::new(opened),
                Err(e) if is_locked(&e) && Instant::now() < until => {
                    tokio::time::sleep(LOCK_RETRY).await;
                }
                Err(e) => return Err(e),
            }
        };
        let stop_gauge = CancellationToken::new();
        let gauge = tokio::spawn(copy_counts(
            Arc::downgrade(&tiered),
            Arc::clone(&stats),
            stop_gauge.clone(),
        ));
        Ok(Self {
            tiered,
            gauge,
            stop_gauge,
            stats,
        })
    }

    /// Sends `records`, to the sink while the spool is empty and behind it otherwise. `piece`
    /// reports `Delivered` once the sink has them or a sync covers them.
    pub(crate) async fn send(
        &self,
        records: &[SpoolRecord],
        piece: PieceFinalizer,
    ) -> Result<(), TieredSinkError> {
        self.tiered.send_batch_acked(records, piece).await
    }

    /// Syncs what is spilled, which reports the pieces it covers.
    pub(crate) async fn sync(&self) -> Result<(), TieredSinkError> {
        self.tiered.sync().await
    }

    /// Stops the drain within `grace`, leaving what it holds on disk for the next start.
    pub(crate) async fn close(self, grace: Duration) {
        self.stop_gauge.cancel();
        let _ = self.gauge.await;
        self.stats.note_spool(None);
        let Ok(tiered) = Arc::try_unwrap(self.tiered) else {
            tracing::warn!(
                "the spool is still in use at stop; what it holds is sent at the next start"
            );
            return;
        };
        if tokio::time::timeout(grace, tiered.shutdown())
            .await
            .is_err()
        {
            tracing::warn!(
                "the spool's drain did not stop within the grace period; what it holds is sent at the next start"
            );
        }
    }
}

/// Whether `error` says another open holds the spool.
const fn is_locked(error: &TieredSinkError) -> bool {
    matches!(error, TieredSinkError::SpoolLocked { .. })
}

/// Copies the spool's counts into `stats` until stopped. It holds the spool weakly, so a
/// pipeline that ends without closing it still drops it.
async fn copy_counts(
    tiered: Weak<TieredSink<SinkSender>>,
    stats: Arc<PipelineStats>,
    stop: CancellationToken,
) {
    loop {
        let Some(held) = tiered.upgrade().map(|t| t.spool_state()) else {
            return;
        };
        stats.note_spool(Some(held));
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(GAUGE_EVERY) => {}
        }
    }
}

/// A batch sent and not yet settled, with the cursors it moves.
struct Waiting {
    id: u64,
    cursors: HashMap<StreamId, Cursor>,
    sequences: HashMap<StreamId, u64>,
    status: Option<DeliveryStatus>,
}

/// What the batches at the front of the queue settled to.
#[derive(Debug, Default)]
pub(crate) struct Settled {
    /// The cursors of the delivered batches, the latest of each stream.
    pub cursors: HashMap<StreamId, Cursor>,
    /// The record numbers they stand at.
    pub sequences: HashMap<StreamId, u64>,
    /// How the first batch that was not delivered ended. Every batch after it is dropped from
    /// the queue, and its streams are read again from their stored cursors.
    pub failed: Option<DeliveryStatus>,
}

/// Batches sent through the spool, in the order they were sent, so cursors move in order
/// whatever order their pieces report in.
pub(crate) struct Unsettled {
    queue: VecDeque<Waiting>,
    next_id: u64,
    tx: mpsc::UnboundedSender<(u64, DeliveryStatus)>,
    rx: mpsc::UnboundedReceiver<(u64, DeliveryStatus)>,
}

impl Default for Unsettled {
    fn default() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            queue: VecDeque::new(),
            next_id: 0,
            tx,
            rx,
        }
    }
}

impl Unsettled {
    /// Queues a batch and returns its id and the piece its send reports through.
    pub(crate) fn piece(
        &mut self,
        cursors: HashMap<StreamId, Cursor>,
        sequences: HashMap<StreamId, u64>,
    ) -> (u64, PieceFinalizer) {
        let id = self.push(cursors, sequences, None);
        let tx = self.tx.clone();
        let finalizer = BatchFinalizer::new(move |status| {
            let _ = tx.send((id, status));
        });
        let piece = finalizer.piece();
        finalizer.seal();
        (id, piece)
    }

    /// Queues a batch that had no records to send, so its cursors move in turn.
    pub(crate) fn resolved(
        &mut self,
        cursors: HashMap<StreamId, Cursor>,
        sequences: HashMap<StreamId, u64>,
    ) {
        self.push(cursors, sequences, Some(DeliveryStatus::Delivered));
    }

    fn push(
        &mut self,
        cursors: HashMap<StreamId, Cursor>,
        sequences: HashMap<StreamId, u64>,
        status: Option<DeliveryStatus>,
    ) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.queue.push_back(Waiting {
            id,
            cursors,
            sequences,
            status,
        });
        id
    }

    /// Takes back a batch whose send failed. Its piece's report is ignored.
    pub(crate) fn abandon(&mut self, id: u64) {
        self.queue.retain(|w| w.id != id);
    }

    /// Whether nothing waits.
    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Waits for the next report.
    pub(crate) async fn next_report(&mut self) -> Option<(u64, DeliveryStatus)> {
        self.rx.recv().await
    }

    /// Notes a report. A report for a batch no longer queued is ignored.
    pub(crate) fn note(&mut self, id: u64, status: DeliveryStatus) {
        if let Some(waiting) = self.queue.iter_mut().find(|w| w.id == id) {
            waiting.status = Some(status);
        }
    }

    /// Notes every report that has arrived, then takes the settled batches off the front.
    pub(crate) fn settle(&mut self) -> Settled {
        while let Ok((id, status)) = self.rx.try_recv() {
            self.note(id, status);
        }
        let mut settled = Settled::default();
        while let Some(status) = self.queue.front().and_then(|w| w.status) {
            if status != DeliveryStatus::Delivered {
                settled.failed = Some(status);
                self.queue.clear();
                break;
            }
            if let Some(done) = self.queue.pop_front() {
                settled.cursors.extend(done.cursors);
                settled.sequences.extend(done.sequences);
            }
        }
        settled
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cursor(stream: &str, at: u8) -> HashMap<StreamId, Cursor> {
        HashMap::from([(
            StreamId(stream.into()),
            Cursor(bytes::Bytes::copy_from_slice(&[at])),
        )])
    }

    fn at(settled: &Settled, stream: &str) -> Option<u8> {
        settled
            .cursors
            .get(&StreamId(stream.into()))
            .map(|c| c.0[0])
    }

    /// Batch statuses in send order, the order they report in, where stream `a` stands after,
    /// and how the first undelivered batch ended.
    type Case = (
        &'static [DeliveryStatus],
        &'static [usize],
        Option<u8>,
        Option<DeliveryStatus>,
    );

    /// Reports, in the order they come, and the cursors each settle moves.
    #[test]
    fn cursors_move_in_send_order_and_never_past_a_batch_that_was_not_delivered() {
        use DeliveryStatus::{Delivered, Dropped, Errored, Rejected};
        let cases: [Case; 6] = [
            (
                &[Delivered, Delivered, Delivered],
                &[0, 1, 2],
                Some(2),
                None,
            ),
            (&[Delivered, Delivered, Delivered], &[2, 1], None, None),
            (
                &[Delivered, Errored, Delivered],
                &[2, 0, 1],
                Some(0),
                Some(Errored),
            ),
            (&[Errored, Delivered], &[1, 0], None, Some(Errored)),
            (&[Delivered, Rejected], &[0, 1], Some(0), Some(Rejected)),
            (&[Dropped, Delivered], &[1, 0], None, Some(Dropped)),
        ];
        for (statuses, order, want_at, want_failed) in cases {
            let mut unsettled = Unsettled::default();
            let pieces: Vec<(u64, PieceFinalizer)> = (0..statuses.len())
                .map(|n| unsettled.piece(cursor("a", u8::try_from(n).unwrap()), HashMap::new()))
                .collect();
            let mut pieces: Vec<Option<PieceFinalizer>> =
                pieces.into_iter().map(|(_, p)| Some(p)).collect();
            for &n in order {
                pieces[n].take().unwrap().report(statuses[n]);
            }
            let settled = unsettled.settle();
            assert_eq!(
                at(&settled, "a"),
                want_at,
                "{statuses:?} reported {order:?}"
            );
            assert_eq!(
                settled.failed, want_failed,
                "{statuses:?} reported {order:?}"
            );
            if want_failed.is_some() {
                assert!(unsettled.is_empty(), "a failure drops every later batch");
            }
        }
    }

    #[test]
    fn a_dropped_piece_is_errored_and_an_abandoned_batch_is_ignored() {
        let mut unsettled = Unsettled::default();
        let (_, first) = unsettled.piece(cursor("a", 1), HashMap::new());
        let (abandoned, second) = unsettled.piece(cursor("a", 2), HashMap::new());
        unsettled.abandon(abandoned);
        drop(second);
        first.report(DeliveryStatus::Delivered);
        let settled = unsettled.settle();
        assert_eq!(at(&settled, "a"), Some(1));
        assert_eq!(
            settled.failed, None,
            "the abandoned batch's Errored is ignored"
        );

        let (_, lost) = unsettled.piece(cursor("a", 3), HashMap::new());
        drop(lost);
        assert_eq!(unsettled.settle().failed, Some(DeliveryStatus::Errored));
    }

    #[test]
    fn only_a_spool_held_by_a_live_owner_is_tried_again() {
        let path = || "/spool".to_owned();
        for (error, retried) in [
            (
                TieredSinkError::SpoolLocked {
                    path: path(),
                    pid: Some(7),
                },
                true,
            ),
            (
                TieredSinkError::SpoolLocked {
                    path: path(),
                    pid: None,
                },
                true,
            ),
            (
                TieredSinkError::SpoolOpen {
                    path: path(),
                    message: "locked by an owner from 0.6".into(),
                },
                false,
            ),
            (TieredSinkError::Spool("io".into()), false),
        ] {
            assert_eq!(is_locked(&error), retried, "{error}");
        }
    }

    #[test]
    fn a_batch_with_no_records_waits_its_turn() {
        let mut unsettled = Unsettled::default();
        let (_, first) = unsettled.piece(cursor("a", 1), HashMap::new());
        unsettled.resolved(cursor("b", 7), HashMap::new());
        let settled = unsettled.settle();
        assert!(
            settled.cursors.is_empty(),
            "the marker waits behind the batch before it"
        );
        first.report(DeliveryStatus::Delivered);
        let settled = unsettled.settle();
        assert_eq!((at(&settled, "a"), at(&settled, "b")), (Some(1), Some(7)));
    }
}
