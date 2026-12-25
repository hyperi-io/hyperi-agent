// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/source_stats.rs
// Purpose:   The heartbeat reports what each source read, dropped, lost and failed on
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::fs::File;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use agent_core::config::FilterSection;
use agent_core::file_sink::{FileSink, NdjsonFile, Rotation};
use agent_core::file_tail::FileTailSource;
use agent_core::filter::{FilteredSource, RecordFilter};
use agent_core::heartbeat::HeartbeatSource;
use agent_core::pipeline::PipelineStats;
use agent_core::record::Record;
use agent_core::sink::{Delivery, DeliveryFuture, Sink};
use agent_core::source::Source;
use serde_json::Value;
use tokio::time::Instant;

use crate::common::{
    Fixture, agent, append, eventually, host, lines, pipeline_config, read_records, regex,
};

/// The heartbeat's entry for the source called `name`, in the last heartbeat written.
fn listed(fixture: &Fixture, name: &str) -> Option<Value> {
    let beats: Vec<Record> = read_records(&fixture.out())
        .into_iter()
        .filter(|r| &*r.stamp.source.name == "heartbeat")
        .collect();
    let sources = beats.last()?.event["sources"].as_array()?.clone();
    sources.into_iter().find(|s| s["name"] == name)
}

/// A file source and a fast heartbeat, counting into the same stats.
fn start(
    fixture: &Fixture,
    tail: agent_core::file_tail::FileTailConfig,
) -> (crate::common::Running, Arc<PipelineStats>) {
    let stats = Arc::new(PipelineStats::default());
    let heartbeat = HeartbeatSource::new(
        Duration::from_millis(50),
        Arc::clone(&stats),
        host(),
        agent(),
    );
    let sources: Vec<Arc<dyn Source>> =
        vec![Arc::new(FileTailSource::new(tail)), Arc::new(heartbeat)];
    let sink = FileSink::new(NdjsonFile::new(
        fixture.out(),
        Rotation {
            max_bytes: u64::MAX,
            keep: 1,
        },
    ));
    let running = fixture.start_counting(
        sources,
        Arc::new(sink),
        pipeline_config(),
        Arc::clone(&stats),
    );
    (running, stats)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_heartbeat_counts_what_a_capped_filtered_source_read_dropped_and_lost() {
    let fixture = Fixture::new();
    let mut tail = fixture.tail_config("*.log");
    tail.exclude = vec![regex("^skip-")];
    tail.max_events_per_sec = NonZeroU32::new(500);
    let (running, _) = start(&fixture, tail);
    let log = fixture.log("app.log");

    let mut written = lines("keep", 0..12);
    written.extend(lines("skip", 0..5));
    append(&log, &written);
    let counted = |want: u64| {
        let fixture = &fixture;
        move || listed(fixture, "logs").is_some_and(|s| s["read"] == want)
    };
    assert!(
        eventually(Duration::from_secs(10), counted(17)).await,
        "the heartbeat never showed 17 read: {:?}",
        listed(&fixture, "logs")
    );
    let counts = listed(&fixture, "logs").unwrap();
    assert_eq!(
        counts["dropped"], 5,
        "the exclude pattern, and not the cap: {counts}"
    );
    assert_eq!(counts["gaps"], 0, "{counts}");
    assert_eq!(counts["errors"], 0, "{counts}");
    assert!(counts.get("last_error").is_none(), "{counts}");
    assert!(
        eventually(Duration::from_secs(10), || fixture.delivered().len() == 12).await,
        "the cap held records back for good: {:?}",
        fixture.delivered()
    );

    // Truncating the file loses what was after the cursor: a gap, then the new lines.
    File::create(&log).unwrap();
    append(&log, &lines("after", 0..2));
    assert!(
        eventually(Duration::from_secs(10), counted(19)).await,
        "{:?}",
        listed(&fixture, "logs")
    );
    let counts = listed(&fixture, "logs").unwrap();
    assert_eq!(
        (counts["gaps"].as_u64(), counts["dropped"].as_u64()),
        (Some(1), Some(5)),
        "{counts}"
    );
    running.stop().await;
}

/// Takes the start record, and anything else once opened.
struct Shut {
    open: Arc<AtomicBool>,
}

impl Sink for Shut {
    fn deliver<'a>(&'a self, batch: &'a [Record], _: Instant) -> DeliveryFuture<'a> {
        let take = self.open.load(Ordering::Relaxed) || &*batch[0].stamp.source.kind == "agent";
        Box::pin(async move {
            if take {
                Delivery::Delivered
            } else {
                Delivery::Retry {
                    after: Some(Duration::from_millis(5)),
                    reason: "shut".into(),
                }
            }
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_behind_a_shut_sink_shows_its_channel_depth_and_it_drains_when_the_sink_opens() {
    let fixture = Fixture::new();
    let stats = Arc::new(PipelineStats::default());
    let open = Arc::new(AtomicBool::new(false));
    append(&fixture.log("app.log"), &lines("q", 0..40));
    // Its rules drop the 4 lines ending in 5, which must leave the depth too.
    let rules = [FilterSection::drop(r#"event.message.endsWith("5")"#)];
    let filter = RecordFilter::new(&rules, false, Arc::new(|| {}))
        .unwrap()
        .unwrap();
    let tail = Arc::new(FileTailSource::new(fixture.tail_config("*.log")));
    let running = fixture.start_counting(
        vec![Arc::new(FilteredSource::new(tail, filter))],
        Arc::new(Shut {
            open: Arc::clone(&open),
        }),
        pipeline_config(),
        Arc::clone(&stats),
    );
    let entry = |stats: &PipelineStats| {
        stats
            .sources
            .report()
            .sources
            .into_iter()
            .find(|s| s.name == "logs")
    };
    assert!(
        eventually(Duration::from_secs(10), || entry(&stats)
            .is_some_and(|s| s.read == 40 && s.depth > 0))
        .await,
        "{:?}",
        entry(&stats)
    );
    let held = entry(&stats).unwrap();
    assert!(held.depth <= 40, "{held:?}");

    open.store(true, Ordering::Relaxed);
    assert!(
        eventually(Duration::from_secs(10), || {
            stats.snapshot().delivered == 36 && entry(&stats).is_some_and(|s| s.depth == 0)
        })
        .await,
        "{:?}",
        entry(&stats)
    );
    running.stop().await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_the_source_rejects_shows_as_an_error_with_its_text() {
    let fixture = Fixture::new();
    append(&fixture.log("app.log"), &lines("h", 0..3));
    // A second name makes both files refused while links are not followed.
    std::fs::hard_link(fixture.log("app.log"), fixture.log("other.log")).unwrap();
    let (running, _) = start(&fixture, fixture.tail_config("*.log"));
    let failing = || listed(&fixture, "logs").is_some_and(|s| s["errors"].as_u64() >= Some(1));
    assert!(
        eventually(Duration::from_secs(10), failing).await,
        "{:?}",
        listed(&fixture, "logs")
    );
    let counts = listed(&fixture, "logs").unwrap();
    let text = counts["last_error"].as_str().unwrap();
    assert!(
        text.starts_with("cannot open file: more than one hard link") && text.contains(".log"),
        "{text}"
    );
    assert_eq!(counts["read"], 0, "{counts}");
    running.stop().await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_folder_that_cannot_be_listed_is_reported_once() {
    use agent_core::file_tail::Links;

    let fixture = Fixture::new();
    // A link to itself refuses a listing for any account, root included.
    std::os::unix::fs::symlink("loop", fixture.log("loop")).unwrap();
    let mut tail = fixture.tail_config("loop/*.log");
    tail.links = Links::Follow;
    let (running, _stats) = start(&fixture, tail);
    let failed = || listed(&fixture, "logs").is_some_and(|s| s["errors"] == 1);
    assert!(
        eventually(crate::common::WAIT, failed).await,
        "{:?}",
        listed(&fixture, "logs")
    );
    // Many listings pass at 20 ms each.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let counts = listed(&fixture, "logs").unwrap();
    let text = counts["last_error"].as_str().unwrap();
    assert!(text.starts_with("cannot list path: "), "{text}");
    assert_eq!(counts["errors"], 1, "{counts}");
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bytes_held_in_a_deleted_file_are_reported_until_the_source_lets_go() {
    let fixture = Fixture::new();
    let mut tail = fixture.tail_config("*.log");
    tail.release_after_idle_polls = u32::MAX;
    let (running, stats) = start(&fixture, tail);
    let log = fixture.log("app.log");
    append(&log, &lines("d", 0..10));
    let size = std::fs::metadata(&log).unwrap().len();
    assert!(
        eventually(Duration::from_secs(10), || listed(&fixture, "logs")
            .is_some_and(|s| s["read"] == 10))
        .await
    );
    assert_eq!(
        stats.sources.held_deleted_bytes(),
        0,
        "the file is still named"
    );

    std::fs::remove_file(&log).unwrap();
    assert!(
        eventually(Duration::from_secs(10), || stats
            .sources
            .held_deleted_bytes()
            == size)
        .await,
        "held {} of {size}",
        stats.sources.held_deleted_bytes()
    );
    let beat_says = || {
        let beats: Vec<Record> = read_records(&fixture.out())
            .into_iter()
            .filter(|r| &*r.stamp.source.name == "heartbeat")
            .collect();
        beats
            .last()
            .is_some_and(|b| b.event["held_deleted_bytes"] == size)
    };
    assert!(eventually(Duration::from_secs(10), beat_says).await);

    // A stopped source has closed its files.
    running.stop().await;
    assert_eq!(stats.sources.held_deleted_bytes(), 0);
}
