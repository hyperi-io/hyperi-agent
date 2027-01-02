// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/pipeline.rs
// Purpose:   At-least-once delivery across graceful stops and kills
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::collections::HashSet;
use std::time::Duration;

use crate::common::{Fixture, WAIT, append, eventually, lines};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_sends_the_batch_still_filling() {
    use std::sync::Arc;

    use agent_core::file_sink::{FileSink, NdjsonFile, Rotation};
    use agent_core::file_tail::FileTailSource;
    use agent_core::pipeline::{PipelineConfig, PipelineStats};

    let fixture = Fixture::new();
    let written = lines("held", 0..5);
    append(&fixture.log("app.log"), &written);
    let sink = FileSink::new(NdjsonFile::new(
        fixture.out(),
        Rotation {
            max_bytes: u64::MAX,
            keep: 1,
        },
    ));
    // A batch that neither fills nor times out goes only at the stop.
    let config = PipelineConfig {
        max_events: 500,
        max_wait: Duration::from_secs(600),
        ..crate::common::pipeline_config()
    };
    let stats = Arc::new(PipelineStats::default());
    let source = Arc::new(FileTailSource::new(fixture.tail_config("*.log")));
    let running = fixture.start_counting(vec![source], Arc::new(sink), config, Arc::clone(&stats));
    let read = || {
        stats
            .sources
            .find("logs")
            .is_some_and(|source| source.snapshot("logs").read >= 5)
    };
    assert!(
        eventually(WAIT, read).await,
        "the source never read the lines"
    );
    assert!(fixture.delivered().is_empty(), "sent before the stop");

    running.stop().await;
    assert_eq!(fixture.delivered(), written);
}

/// A file sink that answers a batch of file records 3 s after writing it, as a slow sync does.
struct SlowAck(agent_core::file_sink::FileSink);

impl agent_core::sink::Sink for SlowAck {
    fn deliver<'a>(
        &'a self,
        batch: &'a [agent_core::record::Record],
        deadline: tokio::time::Instant,
    ) -> agent_core::sink::DeliveryFuture<'a> {
        Box::pin(async move {
            let delivery = self.0.deliver(batch, deadline).await;
            if batch.iter().any(|r| &*r.stamp.source.kind == "file") {
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
            delivery
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_the_sink_takes_slowly_at_the_stop_is_not_sent_again() {
    use std::sync::Arc;

    use agent_core::file_sink::{FileSink, NdjsonFile, Rotation};
    use agent_core::pipeline::{PipelineConfig, PipelineStats};

    let fixture = Fixture::new();
    let written = lines("slow", 0..5);
    append(&fixture.log("app.log"), &written);
    // The batch goes only at the stop, and the stop grace outlasts the sink's answer.
    let config = PipelineConfig {
        max_events: 500,
        max_wait: Duration::from_secs(600),
        stop_grace: Duration::from_secs(10),
        ..crate::common::pipeline_config()
    };
    let stats = Arc::new(PipelineStats::default());
    let source = Arc::new(agent_core::file_tail::FileTailSource::new(
        fixture.tail_config("*.log"),
    ));
    let sink = Arc::new(SlowAck(FileSink::new(NdjsonFile::new(
        fixture.out(),
        Rotation {
            max_bytes: u64::MAX,
            keep: 1,
        },
    ))));
    let running = fixture.start_counting(vec![source], sink, config, Arc::clone(&stats));
    let read = || {
        stats
            .sources
            .find("logs")
            .is_some_and(|source| source.snapshot("logs").read >= 5)
    };
    assert!(
        eventually(WAIT, read).await,
        "the source never read the lines"
    );
    running.stop().await;
    assert_eq!(
        fixture.delivered(),
        written,
        "the stop did not send the batch"
    );

    let next = lines("next", 0..1);
    append(&fixture.log("app.log"), &next);
    let running = fixture.start(fixture.tail_config("*.log"));
    assert!(eventually(WAIT, || fixture.delivered().len() > written.len()).await);
    running.stop().await;
    assert_eq!(
        fixture.delivered(),
        [written, next].concat(),
        "the restart sent the stopped batch again"
    );
}

/// Every written line was delivered at least once, and the first delivery of each came in
/// the order it was written.
fn assert_at_least_once_in_order(delivered: &[String], written: &[String]) {
    let mut seen = HashSet::new();
    let first_seen: Vec<&String> = delivered
        .iter()
        .filter(|m| seen.insert(m.as_str()))
        .collect();
    let missing: Vec<&String> = written
        .iter()
        .filter(|w| !seen.contains(w.as_str()))
        .collect();
    assert!(
        missing.is_empty(),
        "{} lines never delivered, first {:?}",
        missing.len(),
        missing.first()
    );
    let written_refs: Vec<&String> = written.iter().collect();
    assert_eq!(
        first_seen, written_refs,
        "first deliveries are out of order"
    );
}

/// Every expected line is in what the sink received, repeats allowed.
fn every_line_in(delivered: Vec<String>, expected: &[String]) -> bool {
    let delivered: HashSet<String> = delivered.into_iter().collect();
    expected.iter().all(|e| delivered.contains(e))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_line_survives_kills_before_and_after_the_first_delivery() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    let mut written = Vec::new();

    // Killed before anything is delivered: the file exists, nothing has been read yet.
    let batch = lines("a", 0..40);
    append(&log, &batch);
    written.extend(batch);
    fixture.start(fixture.tail_config("*.log")).kill().await;

    // Then a run of starts, each killed while lines are still arriving.
    for round in 0..6 {
        let running = fixture.start(fixture.tail_config("*.log"));
        let batch = lines(&format!("r{round}"), 0..150);
        for chunk in batch.chunks(25) {
            append(&log, chunk);
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        written.extend(batch);
        running.kill().await;
    }

    // A last start, stopped only once everything has arrived.
    let running = fixture.start(fixture.tail_config("*.log"));
    let all_in = eventually(WAIT, || every_line_in(fixture.delivered(), &written)).await;
    running.stop().await;

    assert!(all_in, "not every line arrived within {WAIT:?}");
    assert_at_least_once_in_order(&fixture.delivered(), &written);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_graceful_restart_resumes_without_replaying_what_was_acknowledged() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");

    let first = lines("first", 0..100);
    append(&log, &first);
    let running = fixture.start(fixture.tail_config("*.log"));
    assert!(eventually(WAIT, || fixture.delivered().len() >= 100).await);
    running.stop().await;

    let second = lines("second", 0..50);
    append(&log, &second);
    let running = fixture.start(fixture.tail_config("*.log"));
    assert!(eventually(WAIT, || fixture.delivered().len() >= 150).await);
    running.stop().await;

    let expected: Vec<String> = first.into_iter().chain(second).collect();
    assert_eq!(
        fixture.delivered(),
        expected,
        "a graceful stop should leave nothing to replay"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_start_record_goes_first_alone() {
    use agent_core::file_sink::FileSink;

    for spool in [false, true] {
        let fixture = Fixture::new();
        append(&fixture.log("app.log"), &lines("x", 0..3));
        let config = if spool {
            // A write that outlives its deadline still lands, and the retry repeats the batch.
            agent_core::pipeline::PipelineConfig {
                attempt_timeout: WAIT,
                ..fixture.spooled(4096)
            }
        } else {
            crate::common::pipeline_config()
        };
        let sink = std::sync::Arc::new(FileSink::new(fixture.out_file()));
        let running = fixture.start_with(fixture.tail_config("*.log"), sink, config);
        assert!(eventually(WAIT, || fixture.delivered().len() >= 3).await);
        running.stop().await;

        let records = crate::common::read_records(&fixture.out());
        let kinds: Vec<&str> = records.iter().map(|r| &*r.stamp.source.kind).collect();
        assert_eq!(kinds, ["agent", "file", "file", "file"], "spool: {spool}");
        for record in &records[1..] {
            let tags = serde_json::to_value(record).unwrap()["_tags"].take();
            let hyperi = serde_json::json!({ "product": "hyperi-agent", "dataset": "custom.file" });
            assert_eq!(
                tags,
                serde_json::json!({ "hyperi": hyperi }),
                "spool: {spool}"
            );
        }
    }
}

/// A sink that refuses one batch, which goes to disk, and never answers the next. It owes its
/// receiver one more send when it closes.
#[derive(Default)]
struct Owing {
    asked: std::sync::atomic::AtomicUsize,
    closed: std::sync::atomic::AtomicBool,
}

impl agent_core::sink::Sink for Owing {
    fn deliver<'a>(
        &'a self,
        _batch: &'a [agent_core::record::Record],
        _deadline: tokio::time::Instant,
    ) -> agent_core::sink::DeliveryFuture<'a> {
        let is_first = self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
        Box::pin(async move {
            if !is_first {
                std::future::pending::<()>().await;
            }
            agent_core::sink::Delivery::Retry {
                after: None,
                reason: "503".into(),
            }
        })
    }

    fn close(&self) -> agent_core::sink::ReadyFuture<'_> {
        Box::pin(async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disk_queue_still_sending_at_the_stop_leaves_the_sink_time_to_close() {
    use std::sync::atomic::Ordering::SeqCst;

    let fixture = Fixture::new();
    append(&fixture.log("app.log"), &lines("held", 0..5));
    let sink = std::sync::Arc::new(Owing::default());
    let config = agent_core::pipeline::PipelineConfig {
        attempt_timeout: WAIT,
        stop_grace: Duration::from_secs(5),
        ..fixture.spooled(4096)
    };
    let shared = std::sync::Arc::clone(&sink);
    let stats: std::sync::Arc<agent_core::pipeline::PipelineStats> = std::sync::Arc::default();
    let counts = std::sync::Arc::clone(&stats);
    let tail = agent_core::file_tail::FileTailSource::new(fixture.tail_config("*.log"));
    let running = fixture.start_counting(vec![std::sync::Arc::new(tail)], shared, config, counts);
    let queued = || {
        let spool = stats.snapshot().spool;
        sink.asked.load(SeqCst) == 2 && spool.is_some_and(|s| s.records > 0)
    };
    let asked = eventually(WAIT, queued).await;
    running.stop().await;
    assert!(asked, "the queue never sent what it holds");
    assert!(sink.closed.load(SeqCst), "the queue took the whole grace");
}

/// A receiver, then a second that has taken nothing and refuses all it's sent until it is `open`.
struct Second {
    inner: agent_core::file_sink::FileSink,
    has_moved: std::sync::atomic::AtomicBool,
    open: std::sync::atomic::AtomicBool,
    /// The source types in each batch it refused.
    refused: std::sync::Mutex<Vec<Vec<String>>>,
}

impl agent_core::sink::Sink for Second {
    fn deliver<'a>(
        &'a self,
        batch: &'a [agent_core::record::Record],
        deadline: tokio::time::Instant,
    ) -> agent_core::sink::DeliveryFuture<'a> {
        use std::sync::atomic::Ordering::SeqCst;

        if !self.has_moved.load(SeqCst) || self.open.load(SeqCst) {
            return self.inner.deliver(batch, deadline);
        }
        let kinds = batch.iter().map(|r| r.stamp.source.kind.clone());
        self.refused.lock().unwrap().push(kinds.collect());
        Box::pin(async {
            agent_core::sink::Delivery::Unconfirmed {
                reason: "400".into(),
            }
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_receiver_takes_the_start_record_before_it_can_reject_a_record() {
    use std::sync::atomic::Ordering::SeqCst;

    for spool in [false, true] {
        let fixture = Fixture::new();
        let log = fixture.log("app.log");
        append(&log, &lines("a", 0..3));
        let config = if spool {
            // A write that outlives its attempt lands and is sent again.
            agent_core::pipeline::PipelineConfig {
                attempt_timeout: crate::common::pipeline_config().attempt_timeout,
                ..fixture.spooled(4096)
            }
        } else {
            crate::common::pipeline_config()
        };
        let sink = std::sync::Arc::new(Second {
            inner: agent_core::file_sink::FileSink::new(fixture.out_file()),
            has_moved: false.into(),
            open: false.into(),
            refused: std::sync::Mutex::default(),
        });
        let figures: std::sync::Arc<agent_core::pipeline::PipelineStats> =
            std::sync::Arc::default();
        let counts = std::sync::Arc::clone(&figures);
        let tail = agent_core::file_tail::FileTailSource::new(fixture.tail_config("*.log"));
        let to = std::sync::Arc::clone(&sink) as _;
        let running = fixture.start_counting(vec![std::sync::Arc::new(tail)], to, config, counts);
        assert!(eventually(WAIT, || fixture.delivered().len() == 3).await);

        sink.has_moved.store(true, SeqCst);
        append(&log, &lines("b", 0..40));
        let refusals = || {
            let is_queued = figures.snapshot().spool.is_some_and(|s| s.records > 0);
            sink.refused.lock().unwrap().len() >= 5 && is_queued == spool
        };
        assert!(eventually(WAIT, refusals).await, "spool: {spool}");
        sink.open.store(true, SeqCst);
        let all = [lines("a", 0..3), lines("b", 0..40)].concat();
        let arrived = || fixture.delivered().len() == all.len();
        assert!(eventually(WAIT, arrived).await, "spool: {spool}");
        running.stop().await;

        assert_eq!(fixture.delivered(), all, "spool: {spool}");
        assert!(!fixture.rejects().exists(), "spool: {spool}");
        let refused = sink.refused.lock().unwrap().clone();
        assert!(
            refused[1..].iter().all(|kinds| kinds == &["agent"]),
            "once refused, the start record goes alone, spool: {spool}: {refused:?}"
        );
        let records = crate::common::read_records(&fixture.out());
        let kinds: Vec<&str> = records.iter().map(|r| &*r.stamp.source.kind).collect();
        let starts: Vec<usize> = (0..kinds.len()).filter(|&i| kinds[i] == "agent").collect();
        assert_eq!(
            starts,
            [0, 4],
            "each receiver takes it first, spool: {spool}"
        );
    }
}

/// Refuses every file record after `takes`.
struct SlowRefusal(Duration);

impl agent_core::sink::Sink for SlowRefusal {
    fn deliver<'a>(
        &'a self,
        batch: &'a [agent_core::record::Record],
        _: tokio::time::Instant,
    ) -> agent_core::sink::DeliveryFuture<'a> {
        Box::pin(async move {
            if batch.iter().all(|r| &*r.stamp.source.kind == "agent") {
                return agent_core::sink::Delivery::Delivered;
            }
            tokio::time::sleep(self.0).await;
            agent_core::sink::Delivery::Reject {
                reason: "refused".into(),
            }
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_send_of_a_stop_shares_one_deadline() {
    use std::sync::Arc;

    use agent_core::pipeline::{PipelineConfig, PipelineStats};

    let fixture = Fixture::new();
    append(&fixture.log("app.log"), &lines("bad", 0..64));
    // Narrowing 64 refused records takes 127 sends, or 63 s of them.
    let config = PipelineConfig {
        max_events: 500,
        max_wait: Duration::from_secs(600),
        probe_after_rejects: 1000,
        ..crate::common::pipeline_config()
    };
    let stats = Arc::new(PipelineStats::default());
    let source = Arc::new(agent_core::file_tail::FileTailSource::new(
        fixture.tail_config("*.log"),
    ));
    let sink = Arc::new(SlowRefusal(Duration::from_millis(500)));
    let running = fixture.start_counting(vec![source], sink, config, Arc::clone(&stats));
    let read = || {
        stats
            .sources
            .find("logs")
            .is_some_and(|source| source.snapshot("logs").read >= 64)
    };
    assert!(
        eventually(WAIT, read).await,
        "the source never read the lines"
    );
    let started = tokio::time::Instant::now();
    running.stop().await;
    let took = started.elapsed();
    assert!(took < Duration::from_secs(40), "the stop took {took:?}");
}

/// A process-status file reporting `kib` of resident memory. scalo reads it on Linux only.
#[cfg(target_os = "linux")]
fn set_resident_kib(dir: &std::path::Path, kib: u64) {
    std::fs::write(dir.join("status"), format!("VmRSS:\t{kib} kB\n")).unwrap();
}

/// A sink slow with its first delivery, the start record, so sources have emitted their start
/// markers by the time it lands.
#[cfg(target_os = "linux")]
struct SlowStart {
    inner: agent_core::file_sink::FileSink,
    first: std::sync::atomic::AtomicBool,
}

#[cfg(target_os = "linux")]
impl agent_core::sink::Sink for SlowStart {
    fn deliver<'a>(
        &'a self,
        batch: &'a [agent_core::record::Record],
        deadline: tokio::time::Instant,
    ) -> agent_core::sink::DeliveryFuture<'a> {
        let slow = self.first.swap(false, std::sync::atomic::Ordering::Relaxed);
        Box::pin(async move {
            if slow {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            self.inner.deliver(batch, deadline).await
        })
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reading_pauses_over_the_memory_limit_and_resumes_without_loss() {
    use std::sync::Arc;

    use agent_core::memory::MemoryGate;
    use agent_core::pipeline::PipelineConfig;
    use scalo::memory::{MemoryGuard, MemoryGuardConfig, UsageSource};

    let fixture = Fixture::new();
    let proc_dir = tempfile::tempdir().unwrap();
    set_resident_kib(proc_dir.path(), 4096);
    let guard = MemoryGuard::with_usage_source(
        MemoryGuardConfig {
            limit_bytes: 2 << 20,
            ..MemoryGuardConfig::default()
        },
        UsageSource::ProcStatus(proc_dir.path().to_path_buf()),
    );
    let config = PipelineConfig {
        memory: Some(Arc::new(MemoryGate::with_guard(guard))),
        ..crate::common::pipeline_config()
    };
    let written = lines("m", 0..30);
    append(&fixture.log("app.log"), &written);

    let sink = Arc::new(SlowStart {
        inner: agent_core::file_sink::FileSink::new(agent_core::file_sink::NdjsonFile::new(
            fixture.out(),
            agent_core::file_sink::Rotation {
                max_bytes: u64::MAX,
                keep: 1,
            },
        )),
        first: std::sync::atomic::AtomicBool::new(true),
    });
    let running = fixture.start_with(fixture.tail_config("*.log"), sink, config);

    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        fixture.delivered().is_empty(),
        "records were read while memory was over the limit"
    );
    let stored = fixture.stored_streams();
    assert!(stored.is_empty(), "a cursor moved while paused: {stored:?}");

    set_resident_kib(proc_dir.path(), 0);
    assert!(
        eventually(WAIT, || fixture.delivered().len() >= 30).await,
        "reading did not resume"
    );
    running.stop().await;
    assert_eq!(fixture.delivered(), written, "nothing lost or reordered");
}

/// A reload can take the limit away while reading is paused.
#[tokio::test]
async fn a_run_with_no_memory_limit_is_not_paused_by_the_last_one() {
    use agent_core::file_sink::FileSink;

    let fixture = Fixture::new();
    let stats = std::sync::Arc::new(agent_core::pipeline::PipelineStats::default());
    let paused = &stats.memory_paused;
    paused.store(true, std::sync::atomic::Ordering::Relaxed);
    let config = crate::common::pipeline_config();
    let sink = std::sync::Arc::new(FileSink::new(fixture.out_file()));
    let running = fixture.start_counting(Vec::new(), sink, config, stats.clone());
    let is_reading = || !stats.snapshot().memory_paused;
    assert!(eventually(WAIT, is_reading).await, "while it runs");
    running.stop().await;
}

/// Disk-full faults. `/dev/full` accepts an open and fails every write with ENOSPC, so a
/// symlink to it where the agent writes is a full disk at that file. The cursor store won't
/// write through a link, so for it a folder in its temp file's place stands in for the fault.
#[cfg(target_os = "linux")]
mod disk_full {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    use agent_core::config::FilterSection;
    use agent_core::file_sink::{FileSink, NdjsonFile, Rotation};
    use agent_core::file_tail::FileTailSource;
    use agent_core::filter::{FilteredSource, RecordFilter};
    use agent_core::record::Record;
    use agent_core::sink::{Delivery, DeliveryFuture, Sink};
    use tokio::time::Instant;

    use crate::common::{Fixture, WAIT, append, eventually, lines, logs, pipeline_config};

    fn full(link: &Path) {
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("/dev/full", link).unwrap();
    }

    /// A folder where the store writes its temp file, which fails every commit until removed.
    fn block(temp: &Path) {
        fs::create_dir_all(temp).unwrap();
    }

    fn cursor_file(fixture: &Fixture) -> PathBuf {
        fixture.dir.path().join("state/cursors/cursors.json")
    }

    fn cursor_temp(fixture: &Fixture) -> PathBuf {
        fixture.dir.path().join("state/cursors/cursors.tmp")
    }

    /// Delivers 20 lines and stops cleanly, so their cursor is stored, then blocks the cursor
    /// store and starts again. Returns the stored cursors as the failing store found them.
    async fn run_into_a_failing_cursor_store(
        fixture: &Fixture,
    ) -> (Vec<u8>, crate::common::Running) {
        logs::capture();
        let log = fixture.log("app.log");
        append(&log, &lines("a", 0..20));
        let running = fixture.start(fixture.tail_config("*.log"));
        assert!(eventually(WAIT, || fixture.delivered().len() >= 20).await);
        running.stop().await;
        let stored = fs::read(cursor_file(fixture)).unwrap();

        block(&cursor_temp(fixture));
        let running = fixture.start(fixture.tail_config("*.log"));
        append(&log, &lines("b", 0..40));
        assert!(eventually(WAIT, || fixture.delivered().len() >= 60).await);
        (stored, running)
    }

    fn assert_error_logged_once(fixture: &Fixture) {
        let marker = fixture.dir.path().display().to_string();
        let failures = logs::matching(&marker, "cursors not stored");
        assert_eq!(
            failures.len(),
            1,
            "one line for six failed commits: {failures:?}"
        );
        assert!(failures[0].contains("Is a directory"), "{failures:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_failing_cursor_store_keeps_delivering_keeps_old_cursors_and_logs_once_then_recovers()
    {
        let fixture = Fixture::new();
        let (stored, running) = run_into_a_failing_cursor_store(&fixture).await;

        assert_eq!(
            fs::read(cursor_file(&fixture)).unwrap(),
            stored,
            "a failed commit left the previous cursors alone"
        );
        assert_error_logged_once(&fixture);

        fs::remove_dir(cursor_temp(&fixture)).unwrap();
        append(&fixture.log("app.log"), &lines("c", 0..20));
        let marker = fixture.dir.path().display().to_string();
        assert!(
            eventually(WAIT, || {
                fs::read(cursor_file(&fixture)).unwrap() != stored
                    && fixture.delivered().len() >= 80
            })
            .await
        );
        running.stop().await;
        assert_eq!(logs::matching(&marker, "cursor store recovered").len(), 1);

        let again = fixture.start(fixture.tail_config("*.log"));
        tokio::time::sleep(Duration::from_millis(300)).await;
        again.stop().await;
        assert_eq!(
            fixture.delivered().len(),
            80,
            "after recovery nothing is replayed"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_crash_on_a_failing_cursor_store_replays_only_what_was_not_committed() {
        let fixture = Fixture::new();
        let (_, running) = run_into_a_failing_cursor_store(&fixture).await;
        running.kill().await;
        fs::remove_dir(cursor_temp(&fixture)).unwrap();

        let running = fixture.start(fixture.tail_config("*.log"));
        assert!(eventually(WAIT, || fixture.delivered().len() >= 100).await);
        tokio::time::sleep(Duration::from_millis(300)).await;
        running.stop().await;

        let expected: Vec<String> = lines("a", 0..20)
            .into_iter()
            .chain(lines("b", 0..40))
            .chain(lines("b", 0..40))
            .collect();
        assert_eq!(
            fixture.delivered(),
            expected,
            "the 20 committed lines are not replayed, the 40 uncommitted are"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_dropped_line_stored_after_a_failed_commit_keeps_the_streams_numbers() {
        logs::capture();
        let fixture = Fixture::new();
        block(&cursor_temp(&fixture));
        let log = fixture.log("app.log");
        append(&log, &lines("a", 0..3));
        let rules = [FilterSection::drop(
            r#"event.message.startsWith("gone")"#.to_owned(),
        )];
        let start = || {
            let sink = FileSink::new(NdjsonFile::new(
                fixture.out(),
                Rotation {
                    max_bytes: u64::MAX,
                    keep: 1,
                },
            ));
            let filter = RecordFilter::new(&rules, false, Arc::new(|| {}))
                .unwrap()
                .unwrap();
            let tail = Arc::new(FileTailSource::new(fixture.tail_config("*.log")));
            let source = Arc::new(FilteredSource::new(tail, filter));
            fixture.start_sources(vec![source], Arc::new(sink), pipeline_config())
        };
        let running = start();
        assert!(eventually(WAIT, || fixture.delivered().len() == 3).await);
        let marker = fixture.dir.path().display().to_string();
        let failed = || !logs::matching(&marker, "cursors not stored").is_empty();
        assert!(eventually(WAIT, failed).await, "no commit failed");
        fs::remove_dir(cursor_temp(&fixture)).unwrap();
        append(&log, &["gone".to_owned()]);
        assert!(eventually(WAIT, || cursor_file(&fixture).exists()).await);
        running.stop().await;

        append(&log, &["b".to_owned()]);
        let running = start();
        assert!(eventually(WAIT, || fixture.delivered().len() == 4).await);
        running.stop().await;
        let seqs: Vec<u64> = super::numbered(&fixture).iter().map(|n| n.2).collect();
        assert_eq!(seqs, [1, 2, 3, 4]);
    }

    /// Takes every record except "bad", which the receiver refuses.
    struct RefusesBad(FileSink);

    impl Sink for RefusesBad {
        fn deliver<'a>(&'a self, batch: &'a [Record], deadline: Instant) -> DeliveryFuture<'a> {
            if batch.iter().any(|r| r.event["message"] == "bad") {
                return Box::pin(async {
                    Delivery::Reject {
                        reason: "refused".into(),
                    }
                });
            }
            self.0.deliver(batch, deadline)
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_full_reject_file_holds_the_pipeline_logs_once_and_loses_nothing_on_recovery() {
        logs::capture();
        let fixture = Fixture::new();
        full(&fixture.rejects());
        let mut written = lines("x", 0..3);
        written.push("bad".into());
        written.extend(lines("y", 0..3));
        append(&fixture.log("app.log"), &written);
        let sink = FileSink::new(NdjsonFile::new(
            fixture.out(),
            Rotation {
                max_bytes: u64::MAX,
                keep: 1,
            },
        ));
        let running = fixture.start_with(
            fixture.tail_config("*.log"),
            Arc::new(RefusesBad(sink)),
            pipeline_config(),
        );

        let marker = fixture.dir.path().display().to_string();
        let failing = || logs::matching(&marker, "cannot write the reject file");
        assert!(
            eventually(WAIT, || !failing().is_empty()).await,
            "the failed reject write was never logged"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        let failures = failing();
        assert_eq!(
            failures.len(),
            1,
            "logged once however long it holds: {failures:?}"
        );
        assert!(
            !fixture.delivered().iter().any(|m| m.starts_with("y-")),
            "records behind the unrecorded reject were delivered"
        );

        fs::remove_file(fixture.rejects()).unwrap();
        let expected: Vec<String> = written.iter().filter(|m| *m != "bad").cloned().collect();
        assert!(
            eventually(WAIT, || fixture.delivered() == expected).await,
            "{:?}",
            fixture.delivered()
        );
        running.stop().await;
        assert_eq!(
            logs::matching(&marker, "reject file written again").len(),
            1
        );
        let rejected = fs::read_to_string(fixture.rejects()).unwrap();
        assert_eq!(rejected.lines().count(), 1, "{rejected}");
        assert!(rejected.contains("bad"));
    }
}

/// The `(message, stream, seq)` of every file record the sink wrote, in order.
fn numbered(fixture: &Fixture) -> Vec<(String, String, u64)> {
    crate::common::read_records(&fixture.out())
        .into_iter()
        .filter(|r| &*r.stamp.source.kind == "file")
        .map(|r| {
            let sequence = r.sequence.expect("every delivered record is numbered");
            (
                r.event["message"].as_str().unwrap_or_default().to_owned(),
                sequence.stream,
                sequence.seq,
            )
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_streams_numbers_run_on_across_a_restart_and_are_stored_with_its_cursor() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");

    append(&log, &lines("first", 0..100));
    let running = fixture.start(fixture.tail_config("*.log"));
    assert!(eventually(WAIT, || fixture.delivered().len() >= 100).await);
    running.stop().await;

    append(&log, &lines("second", 0..50));
    let running = fixture.start(fixture.tail_config("*.log"));
    assert!(eventually(WAIT, || fixture.delivered().len() >= 150).await);
    running.stop().await;

    let all = numbered(&fixture);
    let seqs: Vec<u64> = all.iter().map(|(_, _, seq)| *seq).collect();
    assert_eq!(
        seqs,
        (1..=150).collect::<Vec<u64>>(),
        "no number missing or repeated"
    );
    let stream = &all[0].1;
    assert!(all.iter().all(|(_, s, _)| s == stream), "one stream");

    let store =
        agent_core::cursor::CursorStore::open(fixture.dir.path().join("state").join("cursors"))
            .unwrap();
    assert_eq!(
        store.sequences().unwrap()[&agent_core::cursor::StreamId(stream.clone())],
        150
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replay_after_a_kill_numbers_each_record_as_it_was_before() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    let mut written = 0;

    for round in 0..4 {
        let running = fixture.start(fixture.tail_config("*.log"));
        let batch = lines(&format!("r{round}"), 0..120);
        for chunk in batch.chunks(20) {
            append(&log, chunk);
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        written += batch.len();
        running.kill().await;
    }
    let running = fixture.start(fixture.tail_config("*.log"));
    // Replays after each kill deliver duplicates, so count distinct lines.
    assert!(
        eventually(WAIT, || {
            fixture
                .delivered()
                .into_iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                >= written
        })
        .await
    );
    running.stop().await;

    let mut number_of = std::collections::HashMap::new();
    for (message, _, seq) in numbered(&fixture) {
        let first = *number_of.entry(message.clone()).or_insert(seq);
        assert_eq!(first, seq, "{message} was numbered twice, differently");
    }
    let mut seqs: Vec<u64> = number_of.into_values().collect();
    seqs.sort_unstable();
    assert_eq!(
        seqs,
        (1..=written as u64).collect::<Vec<u64>>(),
        "every line has its own number and none is skipped"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn filtered_records_are_not_sent_and_a_restart_does_not_read_them_again() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use agent_core::config::FilterSection;
    use agent_core::file_sink::{FileSink, NdjsonFile, Rotation};
    use agent_core::file_tail::FileTailSource;
    use agent_core::filter::{FilteredSource, RecordFilter};
    use agent_core::pipeline::PipelineConfig;
    use agent_core::source::Source;

    let rule = |prefix: &str| {
        vec![FilterSection::drop(format!(
            r#"event.message.startsWith("{prefix}")"#
        ))]
    };
    let counting = |drops: &Arc<AtomicU64>| -> agent_core::filter::OnDrop {
        let drops = Arc::clone(drops);
        Arc::new(move || {
            drops.fetch_add(1, Ordering::Relaxed);
        })
    };
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    let start = |source_drops: &Arc<AtomicU64>, sink_drops: &Arc<AtomicU64>| {
        let tail = Arc::new(FileTailSource::new(fixture.tail_config("*.log")));
        let filter = RecordFilter::new(&rule("drop-src"), false, counting(source_drops))
            .unwrap()
            .unwrap();
        let source: Arc<dyn Source> = Arc::new(FilteredSource::new(tail, filter));
        let sink = FileSink::new(NdjsonFile::new(
            fixture.out(),
            Rotation {
                max_bytes: u64::MAX,
                keep: 1,
            },
        ));
        let config = PipelineConfig {
            sink_filter: RecordFilter::new(&rule("drop-sink"), false, counting(sink_drops))
                .unwrap(),
            ..crate::common::pipeline_config()
        };
        fixture.start_sources(vec![source], Arc::new(sink), config)
    };
    let round = |tag: &str| -> (Vec<String>, Vec<String>) {
        let mut all = Vec::new();
        let mut kept = Vec::new();
        for i in 0..30 {
            let prefix = ["keep", "drop-src", "drop-sink"][i % 3];
            let line = format!("{prefix}-{tag}-{i:03}");
            if prefix == "keep" {
                kept.push(line.clone());
            }
            all.push(line);
        }
        (all, kept)
    };

    let (first, mut kept) = round("a");
    append(&log, &first);
    let (source_drops, sink_drops) = (Arc::default(), Arc::default());
    let running = start(&source_drops, &sink_drops);
    assert!(eventually(WAIT, || fixture.delivered().len() >= kept.len()).await);
    running.stop().await;

    let (second, kept_second) = round("b");
    append(&log, &second);
    kept.extend(kept_second);
    let (source_drops, sink_drops) = (Arc::default(), Arc::default());
    let running = start(&source_drops, &sink_drops);
    assert!(eventually(WAIT, || fixture.delivered().len() >= kept.len()).await);
    running.stop().await;
    // A restart that read round a again would drop its 20 filtered lines a second time.
    assert_eq!(
        source_drops.load(Ordering::Relaxed),
        10,
        "source drops in round b"
    );
    assert_eq!(
        sink_drops.load(Ordering::Relaxed),
        10,
        "sink drops in round b"
    );

    assert_eq!(
        fixture.delivered(),
        kept,
        "only kept lines are sent, and a restart reads none again"
    );
}

/// The disk-backed queue: sources read on while the sink fails, and a cursor passes a batch
/// only once the spool has synced it or the sink has it.
mod spool {
    use std::fmt::Write;
    use std::fs;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use agent_core::file_sink::{FileSink, NdjsonFile, Rotation};
    use agent_core::pipeline::{PipelineConfig, PipelineStats};
    use agent_core::record::Record;
    use agent_core::sink::{Delivery, DeliveryFuture, Sink};
    use agent_core::source::Source;
    use tokio::time::Instant;

    use super::{assert_at_least_once_in_order, every_line_in};
    use crate::common::{Fixture, WAIT, append, eventually, lines, pipeline_config};

    /// A file sink that answers Retry until `open`, and then refuses any record whose message is
    /// "bad".
    struct Gated {
        inner: FileSink,
        open: Arc<AtomicBool>,
        /// Whether it takes the start record while shut.
        takes_start: bool,
        /// Batches of file records it answered Retry.
        turned_away: Arc<AtomicUsize>,
    }

    impl Sink for Gated {
        fn deliver<'a>(&'a self, batch: &'a [Record], deadline: Instant) -> DeliveryFuture<'a> {
            let files = batch.iter().any(|r| &*r.stamp.source.kind == "file");
            if !self.open.load(Ordering::Relaxed) && (files || !self.takes_start) {
                self.turned_away
                    .fetch_add(usize::from(files), Ordering::Relaxed);
                return Box::pin(async {
                    Delivery::Retry {
                        after: None,
                        reason: "closed".into(),
                    }
                });
            }
            if batch.iter().any(|r| r.event["message"] == "bad") {
                return Box::pin(async {
                    Delivery::Reject {
                        reason: "refused".into(),
                    }
                });
            }
            self.inner.deliver(batch, deadline)
        }
    }

    fn gated(fixture: &Fixture, open: &Arc<AtomicBool>) -> Gated {
        Gated {
            inner: FileSink::new(NdjsonFile::new(
                fixture.out(),
                Rotation {
                    max_bytes: u64::MAX,
                    keep: 1,
                },
            )),
            open: Arc::clone(open),
            takes_start: false,
            turned_away: Arc::default(),
        }
    }

    fn start(
        fixture: &Fixture,
        open: &Arc<AtomicBool>,
        config: PipelineConfig,
        stats: &Arc<PipelineStats>,
    ) -> crate::common::Running {
        start_into(fixture, gated(fixture, open), config, stats)
    }

    fn start_into(
        fixture: &Fixture,
        sink: Gated,
        config: PipelineConfig,
        stats: &Arc<PipelineStats>,
    ) -> crate::common::Running {
        let source: Arc<dyn Source> = Arc::new(agent_core::file_tail::FileTailSource::new(
            fixture.tail_config("*.log"),
        ));
        fixture.start_counting(vec![source], Arc::new(sink), config, Arc::clone(stats))
    }

    /// `n` lines of 200 hex characters that do not compress, each led by its prefix and number.
    fn noisy(prefix: &str, n: usize) -> Vec<String> {
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        (0..n)
            .map(|i| {
                let mut line = format!("{prefix}-{i:05}-");
                for _ in 0..25 {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    write!(line, "{:08x}", state >> 32).unwrap();
                }
                line
            })
            .collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn kills_mid_spill_lose_nothing_a_cursor_passed_even_once_the_log_is_gone() {
        let fixture = Fixture::new();
        let log = fixture.log("app.log");
        let open = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(PipelineStats::default());
        let mut written = Vec::new();

        for round in 0..4 {
            let running = start(&fixture, &open, fixture.spooled(4096), &stats);
            let batch = lines(&format!("r{round}"), 0..150);
            for chunk in batch.chunks(25) {
                append(&log, chunk);
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            written.extend(batch);
            running.kill().await;
        }

        // Read to the end with the sink down: the spool holds every line, and the cursor
        // stands past them.
        let running = start(&fixture, &open, fixture.spooled(4096), &stats);
        let end = fs::metadata(&log).unwrap().len();
        assert!(
            eventually(WAIT, || fixture.stored_offsets() == [end]).await,
            "the cursor never passed the spooled lines: {:?} of {end}",
            fixture.stored_offsets()
        );
        running.kill().await;
        assert!(fixture.delivered().is_empty(), "the sink was down");

        // Rotated away: only the spool still has the lines.
        fs::remove_file(&log).unwrap();
        open.store(true, Ordering::Relaxed);
        let running = start(&fixture, &open, fixture.spooled(4096), &stats);
        let all_in = eventually(WAIT, || every_line_in(fixture.delivered(), &written)).await;
        running.stop().await;
        assert!(all_in, "not every spooled line arrived in time");
        assert_at_least_once_in_order(&fixture.delivered(), &written);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_full_spool_holds_the_sources_and_loses_nothing() {
        let fixture = Fixture::new();
        let log = fixture.log("app.log");
        let open = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(PipelineStats::default());
        let written = noisy("n", 3000);
        append(&log, &written);
        let end = fs::metadata(&log).unwrap().len();

        // A sync slower than the fill makes the spool full before its first sync reports, as
        // a slow disk does, and the cursor must still move to what that sync covers.
        let sync = Duration::from_secs(2);
        let mut config = fixture.spooled(256);
        if let Some(spool) = config.spool.as_mut() {
            spool.sync_interval = sync;
        }
        // The cursor waits a whole sync to move, so a stop is only a stop after more than one.
        let still = sync + Duration::from_millis(500);
        let running = start(&fixture, &open, config, &stats);
        let held = || {
            stats
                .snapshot()
                .spool
                .is_some_and(|s| s.records > 0 && s.bytes > 0)
        };
        assert!(eventually(WAIT, held).await, "nothing was spooled");
        // The spool fills at the runner's pace, so wait for the cursor to stop rather than a set time.
        // A cursor still at the start would read as stopped.
        assert!(
            eventually(WAIT, || fixture.stored_offsets().iter().any(|at| *at > 0)).await,
            "no cursor moved"
        );
        let give_up = Instant::now() + WAIT;
        let mut stalled = fixture.stored_offsets();
        loop {
            tokio::time::sleep(still).await;
            let now = fixture.stored_offsets();
            if now == stalled {
                break;
            }
            assert!(
                Instant::now() < give_up,
                "the cursor never stopped: {now:?}"
            );
            stalled = now;
        }
        tokio::time::sleep(still).await;
        assert_eq!(
            fixture.stored_offsets(),
            stalled,
            "the cursor moved past a full spool"
        );
        assert!(
            stalled.iter().all(|at| *at < end),
            "a full spool still took the whole log: {stalled:?} of {end}"
        );
        let spool = stats.snapshot().spool.unwrap();
        assert!(spool.bytes <= 256 << 10, "{spool:?}");

        // A write that outlives its deadline still lands, and the retry repeats the batch.
        open.store(true, Ordering::Relaxed);
        let all_in = eventually(WAIT, || every_line_in(fixture.delivered(), &written)).await;
        running.stop().await;
        assert!(all_in, "not every line arrived in time");
        assert_at_least_once_in_order(&fixture.delivered(), &written);
        assert_eq!(
            stats.snapshot().spool,
            None,
            "a stopped pipeline has no spool"
        );
    }

    /// A sync that fails sends every source back to its stored cursors, whether or not the next
    /// batch waits for room in a full spool, and the record numbers go back with them.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_batch_the_spool_could_not_keep_is_read_again_and_numbered_as_before() {
        use crate::common::logs;

        logs::capture();
        // (the most KiB the spool holds, lines written while the sink is shut): the second fills
        // the spool before its first sync.
        for (round, (max_kib, n)) in [(4096, 200), (256, 3000)].into_iter().enumerate() {
            let fixture = Fixture::new();
            let log = fixture.log("app.log");
            let open = Arc::new(AtomicBool::new(false));
            let stats = Arc::new(PipelineStats::default());
            let mut config = fixture.spooled(max_kib);
            if let Some(spool) = config.spool.as_mut() {
                spool.sync_interval = Duration::from_secs(3);
            }
            let dir = config.spool.as_ref().unwrap().dir.clone();
            let away = fixture.dir.path().join("away");
            fs::create_dir(&away).unwrap();
            let move_segments = |from: &std::path::Path, to: &std::path::Path| {
                for entry in fs::read_dir(from).into_iter().flatten().flatten() {
                    if entry.path().extension().is_some_and(|x| x == "q") {
                        fs::rename(entry.path(), to.join(entry.file_name())).unwrap();
                    }
                }
            };
            let mut written = noisy("n", n);
            append(&log, &written);
            let running = start(&fixture, &open, config, &stats);
            // A segment that is not where it was written fails the sync that covers it.
            let sent_back = || {
                move_segments(&dir, &away);
                logs::matching("", "a batch was not stored in the spool").len() > round
            };
            assert!(
                eventually(WAIT, sent_back).await,
                "{max_kib} KiB: no sync failed"
            );
            move_segments(&away, &dir);

            let more = noisy("m", 20);
            append(&log, &more);
            written.extend(more);
            open.store(true, Ordering::Relaxed);
            let all_in = eventually(WAIT, || every_line_in(fixture.delivered(), &written)).await;
            running.stop().await;
            assert!(all_in, "{max_kib} KiB: not every line arrived in time");
            let mut number_of = std::collections::BTreeMap::new();
            for (message, _, seq) in super::numbered(&fixture) {
                let first = number_of.entry(seq).or_insert_with(|| message.clone());
                assert_eq!(*first, message, "{seq} is the number of two lines");
            }
            let seqs: Vec<u64> = number_of.keys().copied().collect();
            assert_eq!(seqs, (1..=written.len() as u64).collect::<Vec<u64>>());
            let in_order: Vec<String> = number_of.into_values().collect();
            assert_eq!(in_order, written, "{max_kib} KiB: numbered out of order");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn turning_the_spool_off_in_an_outage_loses_nothing_it_holds() {
        let fixture = Fixture::new();
        let log = fixture.log("app.log");
        let open = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(PipelineStats::default());
        let written = lines("held", 0..50);
        append(&log, &written);
        let running = start(&fixture, &open, fixture.spooled(4096), &stats);
        let end = fs::metadata(&log).unwrap().len();
        assert!(
            eventually(WAIT, || fixture.stored_offsets() == [end]).await,
            "the cursor never passed the spooled lines"
        );
        assert!(
            eventually(WAIT, || stats.oldest_unread().is_some()).await,
            "the lines on disk wait, and the oldest of them counts"
        );
        running.stop().await;
        fs::remove_file(&log).unwrap();

        let off = PipelineConfig {
            left_over_spool: Some(fixture.spooled(4096).spool.unwrap().dir),
            ..pipeline_config()
        };
        let running = start(&fixture, &open, off.clone(), &stats);
        let held = || stats.snapshot().spool.is_some_and(|s| s.records == 50);
        assert!(
            eventually(WAIT, held).await,
            "the heartbeat does not count what is left: {:?}",
            stats.snapshot()
        );
        running.stop().await;
        assert!(fixture.delivered().is_empty(), "the sink was down");

        open.store(true, Ordering::Relaxed);
        let running = start(&fixture, &open, off, &stats);
        let all_in = eventually(WAIT, || every_line_in(fixture.delivered(), &written)).await;
        running.stop().await;
        assert!(all_in, "{:?}", fixture.delivered());
        assert_at_least_once_in_order(&fixture.delivered(), &written);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_spool_that_will_not_open_leaves_the_cursors_held_and_says_so() {
        #[cfg(target_os = "linux")]
        crate::common::logs::capture();
        let fixture = Fixture::new();
        let open = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(PipelineStats::default());
        let config = fixture.spooled(4096);
        let dir = &config.spool.as_ref().unwrap().dir;
        fs::create_dir_all(dir.parent().unwrap()).unwrap();
        fs::write(dir, b"a file where the spool's folder goes").unwrap();
        let written = lines("u", 0..20);
        append(&fixture.log("app.log"), &written);

        // It takes the start record, or no batch of lines would be tried.
        let mut sink = gated(&fixture, &open);
        sink.takes_start = true;
        let turned_away = Arc::clone(&sink.turned_away);
        let running = start_into(&fixture, sink, config, &stats);
        assert!(
            eventually(WAIT, || {
                stats.snapshot().spool.is_some_and(|s| !s.available)
            })
            .await,
            "the heartbeat never said the spool is unavailable"
        );
        assert!(
            eventually(WAIT, || turned_away.load(Ordering::Relaxed) >= 2).await,
            "no batch of lines was sent twice"
        );
        assert!(
            fixture.stored_offsets().iter().all(|at| *at == 0),
            "a cursor moved with the sink down and no spool: {:?}",
            fixture.stored_offsets()
        );

        open.store(true, Ordering::Relaxed);
        assert!(
            eventually(WAIT, || { every_line_in(fixture.delivered(), &written) }).await,
            "{:?}",
            fixture.delivered()
        );
        running.stop().await;
        assert_at_least_once_in_order(&fixture.delivered(), &written);
        assert_eq!(
            stats.snapshot().spool,
            None,
            "a stopped pipeline has no spool"
        );
        #[cfg(target_os = "linux")]
        {
            let marker = fixture.dir.path().display().to_string();
            let said = crate::common::logs::matching(&marker, "the spool could not be opened");
            assert_eq!(said.len(), 1, "{said:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_record_refused_on_the_drain_goes_to_the_reject_file() {
        let fixture = Fixture::new();
        let open = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(PipelineStats::default());
        let mut written = lines("x", 0..5);
        written.push("bad".into());
        written.extend(lines("y", 0..5));
        append(&fixture.log("app.log"), &written);

        let running = start(&fixture, &open, fixture.spooled(4096), &stats);
        assert!(
            eventually(WAIT, || {
                stats.snapshot().spool.is_some_and(|s| s.records >= 11)
            })
            .await,
            "the lines were not spooled"
        );
        // A write that outlives the drain's deadline still lands, and the whole batch is sent
        // again, the reject included.
        open.store(true, Ordering::Relaxed);
        let expected: Vec<String> = written.iter().filter(|m| *m != "bad").cloned().collect();
        assert!(
            eventually(WAIT, || { every_line_in(fixture.delivered(), &expected) }).await,
            "{:?}",
            fixture.delivered()
        );
        running.stop().await;
        assert_at_least_once_in_order(&fixture.delivered(), &expected);
        assert!(!fixture.delivered().iter().any(|m| m == "bad"));
        let rejected = fs::read_to_string(fixture.rejects()).unwrap();
        assert!(
            rejected.lines().count() >= 1 && rejected.lines().all(|l| l.contains("\"bad\"")),
            "{rejected}"
        );
        assert!(stats.snapshot().rejected >= 1, "{:?}", stats.snapshot());
    }
}
