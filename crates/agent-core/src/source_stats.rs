// Project:   hyperi-agent
// File:      crates/agent-core/src/source_stats.rs
// Purpose:   What each source has read, dropped and failed on, for the heartbeat
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What each source has read, dropped and failed on, for the heartbeat.
//!
//! A source counts with relaxed atomics, so a record costs it one add. The heartbeat reads the
//! counters as they stand, so two figures can differ by the few records in flight between them.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Serialize;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

use crate::own_events::mask;
use crate::pipeline::{Backoff, PipelineConfig};
use crate::source::Envelope;

/// Sources the heartbeat lists. Those with errors or gaps come first, then the busiest, so a
/// failing source is never the one left out.
pub const REPORTED_SOURCES: usize = 20;

/// Bytes of a source's last error text kept, so a long message can't fill a heartbeat.
pub const MAX_ERROR_BYTES: usize = 160;

/// The pipeline has closed its channel, so the source stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the pipeline has closed")]
pub struct PipelineClosed;

/// One source's counts. Created through [`SourceRegistry::source`].
#[derive(Debug, Default)]
pub struct SourceStats {
    /// Whether the source runs under the current pipeline.
    active: AtomicBool,
    read: AtomicU64,
    dropped: AtomicU64,
    errors: AtomicU64,
    gaps: AtomicU64,
    undecodable: AtomicU64,
    /// Records sent into the pipeline's channel and not yet taken out of it. Signed because
    /// the receiver can count a record before the sender's add is visible to a reader.
    queued: AtomicI64,
    held_deleted_bytes: AtomicU64,
    last_error: Mutex<Option<String>>,
    noise_drops: Mutex<Vec<String>>,
}

impl SourceStats {
    /// Counts a record the source read from where it reads, whether or not it was sent on.
    pub fn note_read(&self) {
        self.read.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts a record that was read and not sent: dropped by the source's include and exclude
    /// patterns, or a line it couldn't use.
    pub fn note_dropped(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts a gap record the source sent.
    pub fn note_gap(&self) {
        self.gaps.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts a record with bytes that didn't decode in its encoding, sent as U+FFFD.
    pub fn note_undecodable(&self) {
        self.undecodable.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts an error and keeps its text as the last one, credentials masked and cut to
    /// [`MAX_ERROR_BYTES`].
    pub fn note_error(&self, text: &str) {
        // The text first, so a snapshot that sees the count sees the text too.
        *self
            .last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(bounded(&mask(text)));
        self.errors.fetch_add(1, Ordering::Release);
    }

    /// Counts a record the pipeline took out of its channel.
    pub fn note_left_channel(&self) {
        self.queued.fetch_sub(1, Ordering::Relaxed);
    }

    /// Sets the bytes held in files the source has open and that were deleted.
    pub fn set_held_deleted_bytes(&self, bytes: u64) {
        self.held_deleted_bytes.store(bytes, Ordering::Relaxed);
    }

    /// Sets the ids of the noise drops the OS runs for the source now.
    pub fn set_noise_drops(&self, ids: Vec<String>) {
        *(self.noise_drops.lock()).unwrap_or_else(PoisonError::into_inner) = ids;
    }

    /// Sends `envelope` to the pipeline from a blocking thread. A record counts toward the
    /// source's channel depth until the pipeline takes it, and a gap record counts as a gap.
    ///
    /// # Errors
    ///
    /// Returns [`PipelineClosed`] when the pipeline has closed the channel.
    pub fn send_blocking(
        &self,
        out: &mpsc::Sender<Envelope>,
        envelope: Envelope,
    ) -> Result<(), PipelineClosed> {
        self.count_send(envelope, |envelope| match out.try_send(envelope) {
            Err(TrySendError::Full(envelope)) => {
                out.blocking_send(envelope).map_err(|_| PipelineClosed)
            }
            sent => sent.map_err(|_| PipelineClosed),
        })
    }

    /// Counts what `send` does with `envelope` as [`Self::send_blocking`] does.
    ///
    /// # Errors
    ///
    /// Returns [`PipelineClosed`] when `send` does.
    pub fn count_send(
        &self,
        envelope: Envelope,
        send: impl FnOnce(Envelope) -> Result<(), PipelineClosed>,
    ) -> Result<(), PipelineClosed> {
        let is_gap = envelope.record.as_ref().map(|r| r.event["gap"] == true);
        if is_gap.is_some() {
            self.queued.fetch_add(1, Ordering::Relaxed);
        }
        let outcome = send(envelope);
        match (&outcome, is_gap) {
            (Err(_), Some(_)) => {
                self.queued.fetch_sub(1, Ordering::Relaxed);
            }
            (Ok(()), Some(true)) => self.note_gap(),
            _ => {}
        }
        outcome
    }

    /// The counts as they stand, listed under `name`.
    #[must_use]
    pub fn snapshot(&self, name: &str) -> SourceSnapshot {
        SourceSnapshot {
            name: name.to_owned(),
            read: self.read.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Acquire),
            gaps: self.gaps.load(Ordering::Relaxed),
            undecodable: self.undecodable.load(Ordering::Relaxed),
            depth: u64::try_from(self.queued.load(Ordering::Relaxed)).unwrap_or(0),
            last_error: self
                .last_error
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        }
    }
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
const fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// `text` in [`MAX_ERROR_BYTES`] at most, cut on a character boundary and ended with `...`.
fn bounded(text: &str) -> String {
    if text.len() <= MAX_ERROR_BYTES {
        return text.to_owned();
    }
    let mut end = MAX_ERROR_BYTES - "...".len();
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

/// One source's counts at a moment, as the heartbeat lists them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceSnapshot {
    /// The configured source name.
    pub name: String,
    /// Records read, those dropped included.
    pub read: u64,
    /// Records read and not sent.
    pub dropped: u64,
    /// Errors since the agent started.
    pub errors: u64,
    /// Gap records sent.
    pub gaps: u64,
    /// Records with bytes that didn't decode in the source's encoding, left out when none.
    #[serde(skip_serializing_if = "is_zero")]
    pub undecodable: u64,
    /// Records sent into the pipeline's channel and not yet taken out of it.
    pub depth: u64,
    /// The last error's text, when there has been one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// The sources listed in a heartbeat, and how many more there were.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceReport {
    /// At most [`REPORTED_SOURCES`].
    pub sources: Vec<SourceSnapshot>,
    /// Sources running that the list leaves out.
    pub omitted: usize,
}

/// Every source's [`SourceStats`], by configured name. It outlives a config reload, so a
/// source the config keeps across it counts on from where it was.
#[derive(Debug)]
pub struct SourceRegistry {
    sources: Mutex<BTreeMap<String, Arc<SourceStats>>>,
    checking: Arc<tokio::sync::Mutex<()>>,
    /// Starts of any source so far.
    starts: AtomicU32,
    /// Restarts after a failure of the sources another source runs.
    restarts: AtomicU64,
    /// The shortest and longest wait before a failed source starts again.
    waits: Mutex<(Duration, Duration)>,
}

impl Default for SourceRegistry {
    fn default() -> Self {
        let config = PipelineConfig::default();
        Self {
            sources: Mutex::default(),
            checking: Arc::default(),
            starts: AtomicU32::default(),
            restarts: AtomicU64::default(),
            waits: Mutex::new((config.backoff_min, config.backoff_max)),
        }
    }
}

impl SourceRegistry {
    /// What a scan of the checks holds until its thread ends, so none starts beside one that
    /// hangs, over a reload too.
    #[must_use]
    pub fn checking(&self) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(&self.checking)
    }

    /// The counts of `name`, made on first use. A source calls this as it starts, which marks
    /// it as running.
    pub fn source(&self, name: &str) -> Arc<SourceStats> {
        let mut all = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        let stats = Arc::clone(all.entry(name.to_owned()).or_default());
        drop(all);
        stats.active.store(true, Ordering::Relaxed);
        stats
    }

    /// Sets the waits [`SourceRegistry::backoff`] grows between.
    pub(crate) fn set_waits(&self, min: Duration, max: Duration) {
        *self.waits.lock().unwrap_or_else(PoisonError::into_inner) = (min, max);
    }

    /// The waits before a source that keeps failing starts again, for a source that runs others.
    pub(crate) fn backoff(&self) -> Backoff {
        let (min, max) = *self.waits.lock().unwrap_or_else(PoisonError::into_inner);
        Backoff::new(min, max)
    }

    /// Counts a restart of the source `name`, which stopped because of `why`. Until it starts
    /// again the OS runs no noise drop for it.
    pub(crate) fn note_restart(&self, name: &str, why: &str) {
        self.restarts.fetch_add(1, Ordering::Relaxed);
        let stats = self.source(name);
        stats.set_noise_drops(Vec::new());
        stats.note_error(why);
    }

    /// The restarts [`SourceRegistry::note_restart`] counted.
    pub(crate) fn restarts(&self) -> u64 {
        self.restarts.load(Ordering::Relaxed)
    }

    /// Numbers a source's start, above every earlier start of any source.
    pub fn next_start(&self) -> u32 {
        self.starts.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// The number of the latest start, 0 before the first.
    #[must_use]
    pub fn last_start(&self) -> u32 {
        self.starts.load(Ordering::Relaxed)
    }

    /// The counts of `name`, if a source of that name has started.
    #[must_use]
    pub fn find(&self, name: &str) -> Option<Arc<SourceStats>> {
        self.sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .map(Arc::clone)
    }

    /// Starts a pipeline: no source is running yet, the OS runs no noise drop for one, and nothing
    /// is in its channel, whatever a stopped pipeline left there. Counts stay, so a source kept across a reload counts on.
    pub fn begin_run(&self) {
        for stats in self
            .sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
        {
            stats.active.store(false, Ordering::Relaxed);
            stats.queued.store(0, Ordering::Relaxed);
            stats.held_deleted_bytes.store(0, Ordering::Relaxed);
            stats.set_noise_drops(Vec::new());
        }
    }

    /// Bytes held in deleted files by every running source.
    #[must_use]
    pub fn held_deleted_bytes(&self) -> u64 {
        self.sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|s| s.active.load(Ordering::Relaxed))
            .map(|s| s.held_deleted_bytes.load(Ordering::Relaxed))
            .sum()
    }

    /// The ids of the noise drops the OS runs now for any running source, each once.
    #[must_use]
    pub fn noise_drops(&self) -> BTreeSet<String> {
        self.sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|s| s.active.load(Ordering::Relaxed))
            .flat_map(|s| {
                let ids = s.noise_drops.lock();
                ids.unwrap_or_else(PoisonError::into_inner).clone()
            })
            .collect()
    }

    /// Every running source's counts, in name order.
    #[must_use]
    pub fn running(&self) -> Vec<SourceSnapshot> {
        self.sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, s)| s.active.load(Ordering::Relaxed))
            .map(|(name, s)| s.snapshot(name))
            .collect()
    }

    /// The running sources' counts: those with errors and gaps first, then the busiest, up to
    /// [`REPORTED_SOURCES`].
    #[must_use]
    pub fn report(&self) -> SourceReport {
        let mut sources = self.running();
        sources.sort_by(|a, b| {
            let trouble = |s: &SourceSnapshot| s.errors.saturating_add(s.gaps);
            trouble(b)
                .cmp(&trouble(a))
                .then_with(|| b.read.cmp(&a.read))
                .then_with(|| a.name.cmp(&b.name))
        });
        let omitted = sources.len().saturating_sub(REPORTED_SOURCES);
        sources.truncate(REPORTED_SOURCES);
        SourceReport { sources, omitted }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cursor::{Cursor, StreamId};
    use crate::record::tests_support::record;

    fn envelope(record: Option<crate::record::Record>) -> Envelope {
        Envelope {
            stream: StreamId("s".into()),
            record,
            cursor: Cursor::forget(),
            start_no: 1,
        }
    }

    fn gap() -> crate::record::Record {
        let mut gap = record("gap");
        gap.event["gap"] = true.into();
        gap
    }

    /// One thing a source does, and the counts after it.
    type Step = (&'static str, fn(&SourceStats));

    #[test]
    fn each_count_moves_alone() {
        let steps: [Step; 6] = [
            ("read", SourceStats::note_read),
            ("dropped", SourceStats::note_dropped),
            ("gaps", SourceStats::note_gap),
            ("undecodable", SourceStats::note_undecodable),
            ("errors", |s| s.note_error("e")),
            ("depth", |s| {
                s.queued.fetch_add(1, Ordering::Relaxed);
            }),
        ];
        for (field, step) in steps {
            let stats = SourceStats::default();
            step(&stats);
            let json = serde_json::to_value(stats.snapshot("n")).unwrap();
            for key in ["read", "dropped", "errors", "gaps", "undecodable", "depth"] {
                let count = json[key].as_u64().unwrap_or(0);
                assert_eq!(count, u64::from(key == field), "{field} moved {key}");
            }
            assert_eq!(
                json.get("undecodable").is_some(),
                field == "undecodable",
                "undecodable is left out at 0"
            );
        }
    }

    #[test]
    fn the_last_error_is_the_latest_and_is_cut_on_a_character_boundary() {
        let stats = SourceStats::default();
        assert_eq!(stats.snapshot("n").last_error, None);
        stats.note_error("first");
        stats.note_error("second");
        let snap = stats.snapshot("n");
        assert_eq!(
            (snap.errors, snap.last_error.as_deref()),
            (2, Some("second"))
        );

        // A service's command line can hold one.
        stats.note_error("command `dockerd --log-opt splunk-token=made-up-1234` is not read");
        let kept = stats.snapshot("n").last_error.unwrap();
        assert!(!kept.contains("made-up"), "{kept}");

        // A multi-byte character straddling the limit is dropped whole.
        let long = format!("{}{}", "a".repeat(MAX_ERROR_BYTES - 4), "\u{e9}tail");
        stats.note_error(&long);
        let kept = stats.snapshot("n").last_error.unwrap();
        assert_eq!(kept, format!("{}...", "a".repeat(MAX_ERROR_BYTES - 4)));
        let exact = "b".repeat(MAX_ERROR_BYTES);
        stats.note_error(&exact);
        assert_eq!(stats.snapshot("n").last_error.unwrap(), exact, "not cut");
    }

    #[test]
    fn depth_counts_records_from_send_to_take_and_gaps_count_as_gaps() {
        let stats = SourceStats::default();
        let (tx, mut rx) = mpsc::channel(8);
        for sent in [
            envelope(Some(record("a"))),
            envelope(Some(gap())),
            envelope(None),
        ] {
            stats.send_blocking(&tx, sent).unwrap();
        }
        let snap = stats.snapshot("n");
        assert_eq!((snap.depth, snap.gaps), (2, 1), "a marker is no record");
        while let Ok(taken) = rx.try_recv() {
            if taken.record.is_some() {
                stats.note_left_channel();
            }
        }
        assert_eq!(stats.snapshot("n").depth, 0);

        drop(rx);
        assert!(stats.send_blocking(&tx, envelope(Some(gap()))).is_err());
        let snap = stats.snapshot("n");
        assert_eq!(
            (snap.depth, snap.gaps),
            (0, 1),
            "a rejected send counts nowhere"
        );

        stats.note_left_channel();
        assert_eq!(stats.snapshot("n").depth, 0, "never negative");
    }

    #[test]
    fn a_source_that_stopped_has_no_noise_drop_until_it_starts_again() {
        let registry = SourceRegistry::default();
        registry.source("a").set_noise_drops(vec!["one".into()]);
        registry.source("b").set_noise_drops(vec!["two".into()]);
        registry.note_restart("a", "ended");
        assert!(registry.noise_drops().iter().eq(["two"]));
    }

    #[test]
    fn the_report_lists_running_sources_with_trouble_first_and_says_what_it_left_out() {
        let registry = SourceRegistry::default();
        let total = REPORTED_SOURCES + 3;
        for n in 0..total {
            let stats = registry.source(&format!("s{n:02}"));
            for _ in 0..n {
                stats.note_read();
            }
        }
        // The two least busy sources have an error and a gap, and still come first.
        registry.source("s00").note_error("cannot open");
        registry.source("s01").note_gap();
        let report = registry.report();
        assert_eq!(report.sources.len(), REPORTED_SOURCES);
        assert_eq!(report.omitted, 3);
        let names: Vec<&str> = report.sources.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names[..4], ["s01", "s00", "s22", "s21"], "{names:?}");
        assert!(!names.contains(&"s02"), "the quietest are left out");
    }

    #[test]
    fn a_new_run_forgets_sources_it_has_not_restarted_and_keeps_counts() {
        let registry = SourceRegistry::default();
        let kept = registry.source("kept");
        kept.note_read();
        kept.set_held_deleted_bytes(10);
        kept.queued.store(4, Ordering::Relaxed);
        registry.source("removed").set_held_deleted_bytes(5);
        assert_eq!(registry.held_deleted_bytes(), 15);
        for (source, ids) in [("kept", ["b", "a"]), ("removed", ["c", "b"])] {
            registry
                .source(source)
                .set_noise_drops(ids.map(str::to_owned).into());
        }
        assert!(registry.noise_drops().iter().eq(["a", "b", "c"]));

        registry.begin_run();
        assert!(registry.report().sources.is_empty(), "none running yet");
        assert_eq!(registry.held_deleted_bytes(), 0);
        assert!(registry.noise_drops().is_empty());

        let again = registry.source("kept");
        assert!(registry.noise_drops().is_empty(), "it has yet to say");
        assert!(Arc::ptr_eq(&kept, &again));
        let report = registry.report();
        assert_eq!(report.sources.len(), 1);
        assert_eq!(
            (report.sources[0].read, report.sources[0].depth),
            (1, 0),
            "the count stays and the stale queue is gone"
        );
        assert!(registry.find("removed").is_some());
        assert!(registry.find("never").is_none());
    }
}
