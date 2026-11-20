// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/file_tail.rs
// Purpose:   File tail behaviour: patterns, rotation, truncation, long lines
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::fs;
use std::time::Duration;

use agent_core::file_tail::Start;

use crate::common::{Fixture, append, eventually, lines, read_records, regex};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn include_and_exclude_patterns_pick_the_lines_and_dropped_lines_still_move_the_cursor() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    let mut tail = fixture.tail_config("*.log");
    tail.include = vec![regex("^keep")];
    tail.exclude = vec![regex("secret")];

    append(
        &log,
        &[
            "keep-1".into(),
            "drop-1".into(),
            "keep-secret".into(),
            "keep-2".into(),
            "drop-2".into(),
        ],
    );
    let running = fixture.start(tail.clone());
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 2).await);
    running.stop().await;
    assert_eq!(fixture.delivered(), vec!["keep-1", "keep-2"]);

    // Restarted with only dropped lines after the last kept one: none of them is reread.
    let running = fixture.start(tail);
    tokio::time::sleep(Duration::from_millis(300)).await;
    running.stop().await;
    assert_eq!(fixture.delivered(), vec!["keep-1", "keep-2"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotated_file_is_read_to_its_end_and_the_new_file_from_its_start() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    let running = fixture.start(fixture.tail_config("*.log"));

    let before = lines("before", 0..20);
    append(&log, &before);
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 20).await);

    // Lines written just before the rename, then the rename, then a fresh file.
    let late = lines("late", 0..10);
    append(&log, &late);
    fs::rename(&log, fixture.log("app.log.1")).unwrap();
    let after = lines("after", 0..10);
    append(&log, &after);

    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 40).await);
    running.stop().await;

    let delivered = fixture.delivered();
    for line in before.iter().chain(&late).chain(&after) {
        assert!(delivered.contains(line), "{line} missing after rotation");
    }
    assert_eq!(
        delivered.len(),
        40,
        "duplicates after rotation: {delivered:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_truncated_file_is_read_again_from_its_start() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    let running = fixture.start(fixture.tail_config("*.log"));

    append(&log, &lines("old", 0..30));
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 30).await);

    fs::write(&log, b"").unwrap();
    append(&log, &lines("new", 0..3));
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 34).await);
    running.stop().await;

    let delivered = fixture.delivered();
    assert!(
        delivered[30].starts_with("possible gap in"),
        "no gap record first: {:?}",
        &delivered[30..]
    );
    assert_eq!(&delivered[31..], &["new-00000", "new-00001", "new-00002"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_line_is_cut_and_marked_and_the_next_line_is_whole() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    let mut tail = fixture.tail_config("*.log");
    tail.max_line_bytes = 16;

    append(&log, &["x".repeat(40), "short".into()]);
    let running = fixture.start(tail);
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 2).await);
    running.stop().await;

    let records: Vec<_> = read_records(&fixture.out())
        .into_iter()
        .filter(|r| r.source.kind == "file")
        .collect();
    assert_eq!(records[0].event["message"], "x".repeat(16));
    assert_eq!(records[0].event["truncated"], true);
    assert_eq!(records[1].event["message"], "short");
    assert!(records[1].event.get("truncated").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn start_now_skips_what_is_already_there() {
    let fixture = Fixture::new();
    let log = fixture.log("app.log");
    append(&log, &lines("history", 0..5));

    let mut tail = fixture.tail_config("*.log");
    tail.start = Start::Now;
    let running = fixture.start(tail);
    tokio::time::sleep(Duration::from_millis(200)).await;
    append(&log, &lines("live", 0..2));
    assert!(eventually(Duration::from_secs(10), || fixture.delivered().len() >= 2).await);
    running.stop().await;

    assert_eq!(fixture.delivered(), vec!["live-00000", "live-00001"]);
}
