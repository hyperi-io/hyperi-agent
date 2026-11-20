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
