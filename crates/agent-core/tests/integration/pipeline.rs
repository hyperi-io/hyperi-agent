// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/pipeline.rs
// Purpose:   At-least-once delivery across graceful stops and kills
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::collections::HashSet;
use std::time::Duration;

use crate::common::{Fixture, append, eventually, lines};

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
    let all_in = eventually(Duration::from_secs(20), || {
        let delivered: HashSet<String> = fixture.delivered().into_iter().collect();
        written.iter().all(|w| delivered.contains(w))
    })
    .await;
    running.stop().await;

    assert!(all_in, "not every line arrived within 20 s");
    assert_at_least_once_in_order(&fixture.delivered(), &written);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_graceful_restart_resumes_without_replaying_what_was_acknowledged() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");

    let first = lines("first", 0..100);
    append(&log, &first);
    let running = fixture.start(fixture.tail_config("*.log"));
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 100).await);
    running.stop().await;

    let second = lines("second", 0..50);
    append(&log, &second);
    let running = fixture.start(fixture.tail_config("*.log"));
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 150).await);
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
    let fixture = Fixture::new();
    append(&fixture.log("app.log"), &lines("x", 0..3));
    let running = fixture.start(fixture.tail_config("*.log"));
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 3).await);
    running.stop().await;

    let records = crate::common::read_records(&fixture.out());
    assert_eq!(
        records.first().map(|r| r.source.kind.as_str()),
        Some("agent")
    );
    assert_eq!(
        records.iter().filter(|r| r.source.kind == "agent").count(),
        1
    );
}

/// A process-status file reporting `kib` of resident memory. scalo reads it on Linux only.
#[cfg(target_os = "linux")]
fn set_resident_kib(dir: &std::path::Path, kib: u64) {
    std::fs::write(dir.join("status"), format!("VmRSS:\t{kib} kB\n")).unwrap();
}

/// A sink whose first delivery, the start record, takes 300 ms: sources have emitted their
/// start markers by the time it lands, whatever the host's speed.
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
        eventually(Duration::from_secs(10), || fixture.delivered().len() >= 30).await,
        "reading did not resume"
    );
    running.stop().await;
    assert_eq!(fixture.delivered(), written, "nothing lost or reordered");
}
