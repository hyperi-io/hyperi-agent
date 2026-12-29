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

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::mem::DropGuard;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::Poll;
use std::time::Duration;

use scalo::tiered_sink::{
    DiskAwareConfig, OrderingMode, TieredSink, TieredSinkConfig, TieredSinkError, WhenFull,
};
use scalo::transport::{
    BatchFinalizer, DeliveryGuarantee, DeliveryStatus, PayloadFormat, PieceFinalizer,
    Record as SpoolRecord, RecordMeta, SendResult, TransportBase, TransportResult, TransportSender,
};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::cursor::{Cursor, StreamId};
use crate::file_sink::NdjsonFile;
use crate::pipeline::{Backoff, PipelineStats, RejectEntry, SinkDown, deliver_by, estimate_bytes};
use crate::record::Record;
use crate::sink::{Delivery, Sink};

/// Bytes a segment file holds before the next starts. A segment is deleted once every
/// record in it is delivered.
pub const SEGMENT_BYTES: u64 = 16 << 20;

/// How often the heartbeat's spool counts are refreshed.
const GAUGE_EVERY: Duration = Duration::from_secs(1);

/// How full the spool's volume may get, as a fraction, before the spool takes no more and the
/// sources hold. What is left is for the host.
const MAX_VOLUME_USED: f64 = 0.98;

/// The longest a failing sink that names no wait is left alone. The spool fills meanwhile, so it
/// is tried sooner than the pipeline's longest backoff.
const LONGEST_REST: Duration = Duration::from_secs(30);

/// How often the volume is looked at, in seconds.
const VOLUME_CHECK_SECS: u64 = 30;

/// How often spools set aside as damaged are cleared, down to the newest.
const SET_ASIDE_CHECK: Duration = Duration::from_secs(60);

/// How the folder scalo moves a damaged spool to starts its name, with the time after it.
const SET_ASIDE_PREFIX: &str = "corrupt-";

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

impl SpoolConfig {
    /// A spool that is only drained, so nothing its limits govern is written.
    pub(crate) const fn left_over(dir: PathBuf) -> Self {
        Self {
            dir,
            max_bytes: u64::MAX,
            sync_interval: Duration::from_millis(500),
            segment_bytes: SEGMENT_BYTES,
        }
    }
}

/// What the spool's sender takes from the pipeline.
pub(crate) struct SenderParts {
    pub sink: Arc<dyn Sink>,
    pub start_record: Record,
    pub rejects: NdjsonFile,
    pub stats: Arc<PipelineStats>,
    pub transport: &'static str,
    pub attempt_timeout: Duration,
    pub backoff_min: Duration,
    pub backoff_max: Duration,
    pub max_events: usize,
    pub max_bytes: usize,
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

struct SenderState {
    /// The endpoint took the start record, so a record it refuses is the record's fault.
    confirmed: bool,
    rejects_in_a_row: u32,
    sink_down: SinkDown,
    /// Records delivered or rejected in a batch that did not finish, by id. The drain offers
    /// that batch whole again, and the next pass leaves these out.
    settled: HashSet<String>,
    /// How many records each of the next sends takes, the last one first, while a refused batch
    /// is narrowed.
    narrowed: Vec<usize>,
    /// The sink is left alone until then.
    not_before: Option<Instant>,
    /// The waits between failures that name none.
    backoff: Backoff,
}

impl SinkSender {
    pub(crate) fn new(parts: SenderParts) -> Self {
        let longest = parts.backoff_max.min(LONGEST_REST);
        let state = SenderState {
            confirmed: false,
            rejects_in_a_row: 0,
            sink_down: SinkDown::default(),
            settled: HashSet::new(),
            narrowed: Vec::new(),
            not_before: None,
            backoff: Backoff::new(parts.backoff_min.min(longest), longest),
        };
        Self {
            parts,
            state: Mutex::new(state),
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
                state.backoff.reset();
                state.sink_down.note_delivered();
                None
            }
            Delivery::Retry { after, reason } => {
                tracing::warn!(local_only = true, %reason, "start record not delivered; the spool holds the records");
                Some(self.failed(after, &reason))
            }
            Delivery::Hold { reason }
            | Delivery::Reject { reason }
            | Delivery::Unconfirmed { reason } => {
                tracing::error!(local_only = true, %reason, "endpoint refuses the agent's start record: check the sink's envelope, URL and credentials");
                Some(self.failed(Some(self.parts.backoff_max), &reason))
            }
        }
    }

    /// Notes a failure, and leaves the sink alone for the wait it asked for or the next backoff.
    fn failed(&self, after: Option<Duration>, reason: &str) -> SendResult {
        self.state()
            .sink_down
            .note_failed(self.parts.sink_failing_after, reason);
        self.rest(after)
    }

    /// Sends nothing more for `after`, or for the next backoff.
    fn rest(&self, after: Option<Duration>) -> SendResult {
        let mut state = self.state();
        let wait = state.backoff.next(after);
        state.not_before = Some(Instant::now() + wait);
        drop(state);
        SendResult::RetryAfter(wait)
    }

    /// How much longer the sink is to be left alone, unless it says it is ready. scalo's drain
    /// tries again on its own clock whatever wait it is answered, so the wait is kept here.
    async fn held_off(&self) -> Option<Duration> {
        let until = self.state().not_before?;
        let left = until.saturating_duration_since(Instant::now());
        let ready = tokio::select! {
            biased;
            () = self.parts.sink.ready() => true,
            () = std::future::ready(()) => false,
        };
        if left.is_zero() || ready {
            self.state().not_before = None;
            return None;
        }
        Some(left)
    }

    /// How many of `batch` one request takes: up to `most`, within `max_events` and
    /// `max_bytes` as the pipeline fills a batch, and never none.
    fn fits(&self, batch: &[Record], most: usize) -> usize {
        let mut bytes = 0;
        batch
            .iter()
            .take(most.min(self.parts.max_events))
            .take_while(|record| {
                let room = bytes < self.parts.max_bytes;
                bytes += estimate_bytes(record);
                room
            })
            .count()
            .max(1)
    }

    /// Delivers `batch` a request at a time, narrowing a rejected one down to the records at
    /// fault and writing those to the reject file. `settled` counts the records at the front
    /// that are done with. A failure or the deadline leaves the rest to the next pass.
    async fn resolve(
        &self,
        batch: &[Record],
        settled: &mut usize,
        deadline: Instant,
    ) -> SendResult {
        if let Some(failed) = self.probe(deadline).await {
            return failed;
        }
        let mut slowest = Duration::ZERO;
        while *settled < batch.len() {
            let started = Instant::now();
            // An attempt cut off by the deadline may have been stored, and would be sent twice.
            if deadline.saturating_duration_since(started) < slowest {
                return SendResult::Backpressured;
            }
            let rest = &batch[*settled..];
            let narrowed = self.state().narrowed.pop();
            let take = self.fits(rest, narrowed.unwrap_or(usize::MAX));
            let delivery = self.attempt(&rest[..take], deadline).await;
            slowest = slowest.max(started.elapsed());
            if let Some(more) = narrowed
                .and_then(|n| n.checked_sub(take))
                .filter(|n| *n > 0)
            {
                self.state().narrowed.push(more);
            }
            let again = || self.state().narrowed.extend(narrowed.map(|_| take));
            match delivery {
                Delivery::Delivered => {
                    *settled += take;
                    self.parts.stats.record_delivery(take as u64);
                    let mut state = self.state();
                    state.rejects_in_a_row = 0;
                    state.backoff.reset();
                    state.sink_down.note_delivered();
                }
                Delivery::Retry { after, reason } => {
                    again();
                    self.parts.stats.note_retry();
                    tracing::warn!(local_only = true, %reason, records = take, "delivery failed; the spool holds the records");
                    return self.failed(after, &reason);
                }
                Delivery::Hold { reason } => {
                    again();
                    self.parts.stats.note_retry();
                    tracing::error!(local_only = true, %reason, records = take, "sink refuses the batch: check its URL, credentials and TLS settings; the spool holds the records");
                    return self.failed(Some(self.parts.backoff_max), &reason);
                }
                Delivery::Unconfirmed { reason } => {
                    again();
                    tracing::warn!(local_only = true, %reason, "a receiver that has taken nothing yet refused a batch; sending it the start record");
                    self.state().confirmed = false;
                    if let Some(failed) = self.probe(deadline).await {
                        return failed;
                    }
                }
                Delivery::Reject { reason } => {
                    self.state().sink_down.note_delivered();
                    if take > 1 {
                        let half = take / 2;
                        self.state().narrowed.extend([take - half, half]);
                        continue;
                    }
                    if !self.reject(&rest[0], &reason).await {
                        again();
                        return self.rest(None);
                    }
                    *settled += 1;
                    if self.too_many_rejects()
                        && *settled < batch.len()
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
        let deadline = Instant::now() + self.parts.attempt_timeout;
        self.send_batch_by(records, deadline).await
    }

    async fn send_batch_by(&self, records: &[SpoolRecord], deadline: Instant) -> SendResult {
        if let Some(wait) = self.held_off().await {
            return SendResult::RetryAfter(wait);
        }
        let (done, todo): (Vec<Record>, Vec<Record>) = {
            let state = self.state();
            decode(records)
                .into_iter()
                .partition(|record| state.settled.contains(&record.id))
        };
        let mut settled = 0;
        let answer = if todo.is_empty() {
            SendResult::Ok
        } else {
            // The drain runs in a task nothing restarts, so a panic must not end it.
            caught(self.resolve(&todo, &mut settled, deadline))
                .await
                .unwrap_or_else(|| {
                    tracing::error!("the sink panicked; the spool holds the records");
                    self.failed(None, "the sink panicked")
                })
        };
        let mut state = self.state();
        if matches!(answer, SendResult::Ok) {
            for record in done.iter().chain(&todo) {
                state.settled.remove(&record.id);
            }
        } else {
            let ids = todo[..settled].iter().map(|record| record.id.clone());
            state.settled.extend(ids);
        }
        drop(state);
        answer
    }
}

/// What `work` gives, or `None` when it panics. The panic hook has logged it by then.
async fn caught<T>(work: impl Future<Output = T>) -> Option<T> {
    let mut work = pin!(work);
    std::future::poll_fn(|cx| {
        catch_unwind(AssertUnwindSafe(|| work.as_mut().poll(cx)))
            .map_or(Poll::Ready(None), |polled| polled.map(Some))
    })
    .await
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
        let settings = settings(config, &first.parts);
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
            config.dir.clone(),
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

    /// How many records it holds.
    pub(crate) fn records(&self) -> u64 {
        self.tiered.spool_state().entries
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

/// scalo's settings for a spool in `config` that `parts` drains.
fn settings(config: &SpoolConfig, parts: &SenderParts) -> TieredSinkConfig {
    let millis = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
    let mut settings = TieredSinkConfig::new(config.dir.clone());
    settings.ordering = OrderingMode::StrictFifo;
    settings.when_full = WhenFull::Block;
    settings.max_spool_bytes = Some(config.max_bytes);
    settings.segment_bytes = config.segment_bytes;
    settings.sync_interval_ms = millis(config.sync_interval);
    settings.send_timeout_ms = millis(parts.attempt_timeout);
    settings.drain_batch_max_records = parts.max_events.max(1);
    settings.spill_batch_max_records = settings
        .spill_batch_max_records
        .min(settings.drain_batch_max_records);
    settings.disk_aware = Some(DiskAwareConfig {
        max_usage_percent: MAX_VOLUME_USED,
        poll_interval_secs: VOLUME_CHECK_SECS,
    });
    // The sender paces a failing sink itself. scalo's breaker counts each pass the sender holds
    // off as a failure, so a receiver asking for 2 s would get nothing for 30 s.
    settings.circuit_failure_threshold = u32::MAX;
    settings
}

/// The folders a pass is clearing. A pipeline that stops leaves its pass behind it.
static CLEARING: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// Holds `dir` in [`CLEARING`] until dropped. `None` while another pass clears it.
fn clearing(dir: &Path) -> Option<impl Drop> {
    let under_way = || CLEARING.lock().unwrap_or_else(PoisonError::into_inner);
    let mut held = under_way();
    if held.iter().any(|other| other == dir) {
        return None;
    }
    held.push(dir.to_owned());
    drop(held);
    Some(DropGuard::new(dir, move |dir| {
        under_way().retain(|held| held != dir);
    }))
}

/// Deletes every spool scalo set aside in `dir` but the newest, so damage that keeps coming back
/// does not fill the disk.
fn clear_set_aside(dir: &Path) {
    let Some(_clearing) = clearing(dir) else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut aside: Vec<PathBuf> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(SET_ASIDE_PREFIX)
        })
        .map(|e| e.path())
        .collect();
    aside.sort();
    aside.pop();
    for old in aside {
        match std::fs::remove_dir_all(&old) {
            Ok(()) => tracing::info!(path = %old.display(), "deleted an older damaged spool"),
            Err(e) => {
                tracing::warn!(path = %old.display(), error = %e, "cannot delete an older damaged spool");
            }
        }
    }
}

/// Whether `error` says another open holds the spool.
const fn is_locked(error: &TieredSinkError) -> bool {
    matches!(error, TieredSinkError::SpoolLocked { .. })
}

/// Copies the spool's counts into `stats` until stopped, and keeps the spools set aside in `dir`
/// to the newest. It holds the spool weakly, so a pipeline that ends without closing it still
/// drops it.
async fn copy_counts(
    tiered: Weak<TieredSink<SinkSender>>,
    stats: Arc<PipelineStats>,
    dir: PathBuf,
    stop: CancellationToken,
) {
    let mut clear_at = Instant::now();
    let copying = async {
        loop {
            if Instant::now() >= clear_at {
                clear_at = Instant::now() + SET_ASIDE_CHECK;
                let dir = dir.clone();
                let _ = tokio::task::spawn_blocking(move || clear_set_aside(&dir)).await;
            }
            let Some(held) = tiered.upgrade().map(|t| t.spool_state()) else {
                return;
            };
            stats.note_spool(Some(held));
            tokio::time::sleep(GAUGE_EVERY).await;
        }
    };
    // A deletion under way is left to end, as the sink closes after this.
    stop.run_until_cancelled(copying).await;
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

    /// Whether a batch that waits has a cursor for `stream`.
    pub(crate) fn holds(&self, stream: &StreamId) -> bool {
        self.queue.iter().any(|w| w.cursors.contains_key(stream))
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
    use crate::file_sink::Rotation;
    use crate::record::tests_support::record;
    use crate::sink::{DeliveryFuture, ReadyFuture};

    type Answers = Box<dyn Fn(&[Record]) -> Delivery + Send + Sync>;

    /// Answers each request by `answer` after `takes`, and keeps the messages of each.
    struct Scripted {
        takes: Duration,
        answer: Answers,
        ready: std::sync::atomic::AtomicBool,
        requests: Mutex<Vec<Vec<String>>>,
    }

    impl Scripted {
        fn new(
            takes: Duration,
            answer: impl Fn(&[Record]) -> Delivery + Send + Sync + 'static,
        ) -> Arc<Self> {
            Arc::new(Self {
                takes,
                answer: Box::new(answer),
                ready: false.into(),
                requests: Mutex::default(),
            })
        }

        /// The requests that carried more than the start record.
        fn batches(&self) -> Vec<Vec<String>> {
            let requests = self.requests.lock().unwrap();
            let start = vec!["start".to_owned()];
            requests.iter().filter(|r| **r != start).cloned().collect()
        }
    }

    fn message(record: &Record) -> String {
        record.event["message"].as_str().unwrap().to_owned()
    }

    impl Sink for Scripted {
        fn deliver<'a>(&'a self, batch: &'a [Record], _: Instant) -> DeliveryFuture<'a> {
            Box::pin(async move {
                let messages = batch.iter().map(message).collect();
                self.requests.lock().unwrap().push(messages);
                tokio::time::sleep(self.takes).await;
                (self.answer)(batch)
            })
        }

        fn ready(&self) -> ReadyFuture<'_> {
            let ready = self.ready.load(Ordering::Relaxed);
            Box::pin(async move {
                if !ready {
                    std::future::pending::<()>().await;
                }
            })
        }
    }

    /// A sender over `sink` with a 30 s pass, its reject file in `dir`.
    fn sender(sink: &Arc<Scripted>, dir: &Path) -> SinkSender {
        SinkSender::new(SenderParts {
            sink: Arc::clone(sink) as Arc<dyn Sink>,
            start_record: record("start"),
            rejects: NdjsonFile::new(
                dir.join("rejects.ndjson"),
                Rotation {
                    max_bytes: u64::MAX,
                    keep: 1,
                },
            ),
            stats: Arc::default(),
            transport: "test",
            attempt_timeout: Duration::from_secs(30),
            backoff_min: Duration::from_secs(1),
            backoff_max: Duration::from_secs(300),
            max_events: 500,
            max_bytes: 1 << 20,
            probe_after_rejects: 10,
            sink_failing_after: Duration::ZERO,
        })
    }

    /// Records with messages `r0`, `r1` and on, each with an id of its own, as spooled.
    fn spooled(n: usize) -> Vec<SpoolRecord> {
        let records: Vec<Record> = (0..n)
            .map(|i| Record {
                id: format!("id{i}"),
                ..record(&format!("r{i}"))
            })
            .collect();
        encode(&records)
    }

    fn rejected(dir: &Path) -> Vec<String> {
        std::fs::read_to_string(dir.join("rejects.ndjson"))
            .unwrap_or_default()
            .lines()
            .map(|line| {
                let entry: serde_json::Value = serde_json::from_str(line).unwrap();
                entry["record"]["event"]["message"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect()
    }

    fn refused() -> Delivery {
        Delivery::Reject {
            reason: "bad".into(),
        }
    }

    /// (records, how long each request takes, which records are bad). The first takes longer than
    /// a pass to try every record, and the second longer than a pass to narrow to the first bad one.
    #[tokio::test(start_paused = true)]
    async fn a_batch_that_outlasts_a_pass_carries_on_in_the_next_and_repeats_nothing() {
        type Bad = fn(usize) -> bool;
        let cases: [(usize, u64, Bad); 3] = [
            (200, 500, |_| true),
            (64, 6_000, |i| i == 0),
            (200, 1_000, |i| i % 7 == 3),
        ];
        for (n, takes_ms, bad) in cases {
            let dir = tempfile::tempdir().unwrap();
            let is_bad = move |r: &Record| {
                message(r)
                    .strip_prefix('r')
                    .and_then(|i| i.parse().ok())
                    .is_some_and(bad)
            };
            let sink = Scripted::new(Duration::from_millis(takes_ms), move |batch| {
                if batch.iter().any(is_bad) {
                    refused()
                } else {
                    Delivery::Delivered
                }
            });
            let sender = sender(&sink, dir.path());
            let records = spooled(n);
            let mut passes = 0;
            while !matches!(sender.send_batch(&records).await, SendResult::Ok) {
                passes += 1;
                assert!(passes < 100, "{n} records never finished");
            }
            assert!(passes > 0, "{n} records: the case fits one pass");
            let want_bad: Vec<String> = (0..n)
                .filter(|i| bad(*i))
                .map(|i| format!("r{i}"))
                .collect();
            let good = (n - want_bad.len()) as u64;
            assert_eq!(rejected(dir.path()), want_bad, "each reject written once");
            let stats = sender.parts.stats.snapshot();
            assert_eq!(stats.delivered, good, "each sent once");
            assert_eq!(stats.rejected, want_bad.len() as u64);
            assert!(
                sender.state().settled.is_empty(),
                "ids kept after the batch"
            );
            assert_eq!(sender.state().narrowed, Vec::<usize>::new());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_the_receiver_asks_for_is_kept_unless_the_sink_says_it_is_ready() {
        let retry = |after| Delivery::Retry {
            after,
            reason: "busy".into(),
        };
        let hold = || Delivery::Hold {
            reason: "401".into(),
        };
        // (what the sink answers, the least and most seconds before it is tried again)
        let cases = [
            (retry(Some(Duration::from_secs(600))), 600, 750),
            (hold(), 300, 375),
            (retry(None), 0, 1),
        ];
        for (answer, least, most) in cases {
            let dir = tempfile::tempdir().unwrap();
            let given = answer.clone();
            let sink = Scripted::new(Duration::ZERO, move |_| given.clone());
            let sender = sender(&sink, dir.path());
            let records = spooled(3);
            let tries = || sink.requests.lock().unwrap().len();
            sender.send_batch(&records).await;
            assert_eq!(tries(), 1, "{answer:?}");
            let started = Instant::now();
            while tries() == 1 {
                sender.send_batch(&records).await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let waited = started.elapsed().as_secs();
            assert!((least..=most).contains(&waited), "{answer:?}: {waited} s");

            sink.ready.store(true, Ordering::Relaxed);
            sender.send_batch(&records).await;
            assert_eq!(tries(), 3, "{answer:?}: a sink that is ready is tried");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_sink_that_keeps_failing_is_tried_less_often_and_at_once_after_it_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let down = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let failing = Arc::clone(&down);
        let sink = Scripted::new(Duration::ZERO, move |_| {
            if failing.load(Ordering::Relaxed) {
                Delivery::Retry {
                    after: None,
                    reason: "no route".into(),
                }
            } else {
                Delivery::Delivered
            }
        });
        let sender = sender(&sink, dir.path());
        let records = spooled(3);
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(600) {
            sender.send_batch(&records).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // Half of 30 s to all of it apart, after five growing waits.
        let tries = sink.requests.lock().unwrap().len();
        assert!((20..=50).contains(&tries), "{tries} tries in ten minutes");

        down.store(false, Ordering::Relaxed);
        while !matches!(sender.send_batch(&records).await, SendResult::Ok) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(sender.state().backoff.current(), Duration::from_secs(1));
    }

    #[tokio::test]
    async fn a_receiver_that_asks_for_a_second_gets_the_records_after_about_a_second() {
        let dir = tempfile::tempdir().unwrap();
        let asked = std::sync::atomic::AtomicBool::new(false);
        let sink = Scripted::new(Duration::ZERO, move |batch| {
            if message(&batch[0]) != "start" && !asked.swap(true, Ordering::Relaxed) {
                return Delivery::Retry {
                    after: Some(Duration::from_secs(1)),
                    reason: "429".into(),
                };
            }
            Delivery::Delivered
        });
        let config = SpoolConfig::left_over(dir.path().join("spool"));
        let spool = Spool::open(&config, || sender(&sink, dir.path()))
            .await
            .unwrap();
        let (_, piece) = Unsettled::default().piece(cursor("a", 1), HashMap::new());
        let started = std::time::Instant::now();
        spool.send(&spooled(3), piece).await.unwrap();
        while sink.batches().len() < 2 {
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "nothing was sent after the wait"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(started.elapsed() >= Duration::from_secs(1));
        spool.close(Duration::from_secs(5)).await;
    }

    #[tokio::test]
    async fn a_drained_batch_goes_in_requests_the_pipeline_would_send() {
        let dir = tempfile::tempdir().unwrap();
        let size = estimate_bytes(&record("r0"));
        // (max_events, max_bytes, records in each request)
        let cases = [
            (500, 1 << 20, vec![10]),
            (4, 1 << 20, vec![4, 4, 2]),
            (500, 3 * size, vec![3, 3, 3, 1]),
            (500, 1, vec![1; 10]),
        ];
        for (max_events, max_bytes, want) in cases {
            let sink = Scripted::new(Duration::ZERO, |_| Delivery::Delivered);
            let mut sender = sender(&sink, dir.path());
            sender.parts.max_events = max_events;
            sender.parts.max_bytes = max_bytes;
            let answer = sender.send_batch(&spooled(10)).await;
            assert!(matches!(answer, SendResult::Ok), "{answer:?}");
            let sizes: Vec<usize> = sink.batches().iter().map(Vec::len).collect();
            assert_eq!(sizes, want, "{max_events} events, {max_bytes} bytes");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_sink_that_panics_keeps_the_batch_for_the_next_pass() {
        let dir = tempfile::tempdir().unwrap();
        let panicked = std::sync::atomic::AtomicBool::new(false);
        let sink = Scripted::new(Duration::ZERO, move |batch| {
            assert!(
                batch.len() == 1 || panicked.swap(true, Ordering::Relaxed),
                "a sink bug"
            );
            Delivery::Delivered
        });
        let sender = sender(&sink, dir.path());
        let first = sender.send_batch(&spooled(3)).await;
        assert!(matches!(first, SendResult::RetryAfter(_)), "{first:?}");
        tokio::time::sleep(Duration::from_secs(1)).await;
        let second = sender.send_batch(&spooled(3)).await;
        assert!(matches!(second, SendResult::Ok), "{second:?}");
        assert_eq!(sender.parts.stats.snapshot().delivered, 3);
    }

    #[test]
    fn the_spool_leaves_the_host_disk_and_takes_the_pipelines_batch_size() {
        let dir = tempfile::tempdir().unwrap();
        let sink = Scripted::new(Duration::ZERO, |_| Delivery::Delivered);
        let config = SpoolConfig::left_over(dir.path().to_path_buf());
        // (max_events, records a pass takes, records a spilled entry holds)
        for (max_events, drain, spill) in [(500, 500, 500), (50, 50, 50), (2000, 2000, 500)] {
            let mut sender = sender(&sink, dir.path());
            sender.parts.max_events = max_events;
            let settings = settings(&config, &sender.parts);
            assert_eq!(settings.drain_batch_max_records, drain);
            assert_eq!(settings.spill_batch_max_records, spill);
            assert!(
                settings
                    .disk_aware
                    .is_some_and(|d| d.max_usage_percent < 1.0)
            );
        }
    }

    #[test]
    fn only_the_newest_spool_set_aside_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let names = [
            "corrupt-20261201-101500-000000001-0",
            "corrupt-20261224-235959-999999999-0",
            "corrupt-20261225-000000-000000000-0",
            "other",
        ];
        for name in names {
            std::fs::create_dir(dir.path().join(name)).unwrap();
            std::fs::write(dir.path().join(name).join("0.q"), b"segment").unwrap();
        }
        std::fs::write(dir.path().join("0.q"), b"live").unwrap();
        std::fs::write(dir.path().join("corrupt-0-a-file"), b"live").unwrap();
        let newer = "corrupt-20261226-000000-000000000-0";
        for newest in [names[2], names[2], newer] {
            if newest == newer {
                std::fs::create_dir(dir.path().join(newer)).unwrap();
                let _pass = clearing(dir.path()).unwrap();
                clear_set_aside(dir.path());
                assert!(dir.path().join(names[2]).exists(), "one pass at a time");
            }
            clear_set_aside(dir.path());
            let mut left: Vec<String> = std::fs::read_dir(dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            left.sort();
            assert_eq!(left, ["0.q", "corrupt-0-a-file", newest, "other"]);
        }
    }

    #[test]
    fn a_stop_never_waits_on_the_deletion_of_an_old_spool() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let (free, held) = std::sync::mpsc::channel::<()>();
        // Holds the one thread a deletion can run on.
        runtime.spawn_blocking(move || held.recv());
        let stopped = runtime.block_on(async {
            let stop = CancellationToken::new();
            let stats = Arc::new(PipelineStats::default());
            let mut copying = tokio::spawn(copy_counts(
                Weak::new(),
                stats,
                PathBuf::new(),
                stop.clone(),
            ));
            let waited = tokio::time::timeout(Duration::from_millis(50), &mut copying).await;
            assert!(waited.is_err(), "it never waited on the deletion");
            stop.cancel();
            tokio::time::timeout(Duration::from_secs(5), copying).await
        });
        drop(free);
        stopped.unwrap().unwrap();
    }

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
