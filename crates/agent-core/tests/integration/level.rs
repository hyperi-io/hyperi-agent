// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/level.rs
// Purpose:   The load budget steps a busy host's default selection down and back up
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_core::config::{CollectionSection, JournaldSection, Level, SourceSection};
use agent_core::cursor::{Cursor, Cursors, StreamId};
use agent_core::level::{
    BuildLevel, LevelControl, LeveledSource, STEP_DOWN_AFTER, STEP_UP_AFTER, Selection, WINDOW,
};
use agent_core::record::{AgentInfo, Host, Record, SourceInfo};
use agent_core::source::{Envelope, Source, SourceCtx, SourceError};
use agent_core::source_stats::SourceRegistry;
use agent_core::unit_journals::{UnitJournals, WHOLE_JOURNAL};
use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::common::WAIT;

const STREAM: &str = "fake:default";

/// One record every `every`, each cursor the record's number, resuming after its cursor.
struct Fake {
    name: &'static str,
    every: Duration,
}

impl Source for Fake {
    fn name(&self) -> &'static str {
        self.name
    }

    fn owns(&self, stream: &StreamId) -> bool {
        stream.0 == STREAM
    }

    fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
        let every = self.every;
        tokio::spawn(async move {
            let stream = StreamId(STREAM.into());
            let mut n = ctx
                .cursors
                .get(&stream)
                .and_then(|c| <[u8; 8]>::try_from(c.0.as_ref()).ok())
                .map_or_default(u64::from_le_bytes);
            loop {
                tokio::select! {
                    () = ctx.shutdown.cancelled() => return Ok(()),
                    () = tokio::time::sleep(every) => {}
                }
                n += 1;
                let envelope = Envelope {
                    stream: stream.clone(),
                    record: Some(record(n)),
                    cursor: Cursor(Bytes::copy_from_slice(&n.to_le_bytes())),
                    start_no: ctx.start_no,
                };
                if ctx.out.send(envelope).await.is_err() {
                    return Ok(());
                }
            }
        })
    }
}

fn record(n: u64) -> Record {
    let now = time::OffsetDateTime::now_utc();
    Record {
        id: n.to_string(),
        time: Some(now),
        collected: now,
        stamp: agent_core::record::Interned::new(agent_core::record::Stamp {
            host: Host {
                id: None,
                name: "busy".into(),
                os: "windows".into(),
                via: None,
            },
            agent: AgentInfo {
                version: "0".into(),
                id: "busy".into(),
            },
            source: SourceInfo {
                kind: "fake".into(),
                name: "default".into(),
            },
        }),
        labels: agent_core::record::Interned::default(),
        tags: agent_core::tags::Tags::default(),
        sequence: None,
        threat: None,
        event: serde_json::json!({ "n": n }),
    }
}

/// 20 events per second at `medium`, 2 at `low`, against a budget of 10. `low` leaves the whole
/// journal out.
fn fake_at(level: Level) -> Arc<dyn Source> {
    let (name, every) = match level {
        Level::Low => ("default", Duration::from_millis(500)),
        Level::Medium | Level::High => (WHOLE_JOURNAL, Duration::from_millis(50)),
    };
    Arc::new(Fake { name, every })
}

#[tokio::test(start_paused = true)]
async fn a_host_over_budget_steps_to_low_and_back_without_losing_a_record() {
    let collection: CollectionSection =
        serde_json::from_value(serde_json::json!({ "budget": { "eps": 10 } })).unwrap();
    let control = LevelControl::new(&collection, Selection::ByLevel);
    let build: BuildLevel = Arc::new(|level| Ok(vec![fake_at(level)]));
    let mut whole: JournaldSection =
        serde_json::from_value(serde_json::json!({ "name": WHOLE_JOURNAL })).unwrap();
    whole.unit_journals = Some(UnitJournals::default());
    let journals = UnitJournals::default();
    journals.share([&mut SourceSection::Journald(whole)]);
    let mut reader = journals.reader();
    let source = LeveledSource::new(Arc::clone(&control), build, vec![fake_at(Level::Medium)])
        .telling(journals);
    assert!(*reader.borrow_and_update(), "read from the start");
    let shutdown = CancellationToken::new();
    let (tx, mut rx) = mpsc::channel::<Envelope>(1024);
    let received = tokio::spawn(async move {
        let mut numbers = Vec::new();
        while let Some(envelope) = rx.recv().await {
            numbers.push(u64::from_le_bytes(
                <[u8; 8]>::try_from(envelope.cursor.0.as_ref()).unwrap(),
            ));
        }
        numbers
    });
    let start = Instant::now();
    let mut levels = control.subscribe();
    control.spawn(shutdown.clone());
    let running = source.spawn(SourceCtx {
        cursors: Cursors::default(),
        stored: agent_core::cursor::StoredCursors::default(),
        out: tx,
        shutdown: shutdown.clone(),
        start_no: 1,
        registry: std::sync::Arc::default(),
    });

    levels.changed().await.unwrap();
    let down = start.elapsed();
    assert_eq!(*levels.borrow_and_update(), Level::Low);
    reader.changed().await.unwrap();
    assert!(!*reader.borrow_and_update(), "no reader at low");
    assert!(
        down >= STEP_DOWN_AFTER && down <= STEP_DOWN_AFTER + Duration::from_secs(30),
        "stepped down after {down:?}"
    );
    let report = control.report();
    assert_eq!(report["level"], "low");
    assert_eq!(report["pinned"], false);
    assert_eq!(report["budget_eps"], 10);
    assert_eq!(report["over_budget"], true);
    assert_eq!(report["last_step"]["from"], "medium");
    let busiest = report["streams"][STREAM].as_u64().unwrap();
    assert!((18..=20).contains(&busiest), "{busiest} eps at medium");

    levels.changed().await.unwrap();
    let up = start.elapsed().saturating_sub(down);
    assert_eq!(*levels.borrow_and_update(), Level::Medium);
    reader.changed().await.unwrap();
    assert!(*reader.borrow_and_update(), "read at a level run before");
    assert!(
        up >= STEP_UP_AFTER && up <= STEP_UP_AFTER + WINDOW + Duration::from_secs(30),
        "stepped up {up:?} after stepping down"
    );
    let report = control.report();
    assert_eq!(report["level"], "medium");
    assert_eq!(report["over_budget"], false);
    assert_eq!(report["last_step"]["to"], "medium");

    tokio::time::sleep(Duration::from_secs(1)).await;
    shutdown.cancel();
    running.await.unwrap().unwrap();
    let numbers = received.await.unwrap();
    let want: Vec<u64> = (1..=u64::try_from(numbers.len()).unwrap()).collect();
    assert!(numbers.len() > 1000, "{} records", numbers.len());
    assert!(
        numbers == want,
        "a record was lost or sent twice across a level change"
    );
}

#[tokio::test(start_paused = true)]
async fn a_pinned_level_over_budget_never_steps_and_reports_it() {
    let collection: CollectionSection =
        serde_json::from_value(serde_json::json!({ "budget": { "eps": 10 } })).unwrap();
    let collection = collection.naming(&["medium".to_owned()], &[]);
    let control = LevelControl::new(&collection, Selection::ByLevel);
    let build: BuildLevel = Arc::new(|level| Ok(vec![fake_at(level)]));
    let source = LeveledSource::new(Arc::clone(&control), build, vec![fake_at(Level::Medium)]);
    let shutdown = CancellationToken::new();
    let (tx, mut rx) = mpsc::channel::<Envelope>(1024);
    let drained = tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let levels = control.subscribe();
    control.spawn(shutdown.clone());
    let running = source.spawn(SourceCtx {
        cursors: Cursors::default(),
        stored: agent_core::cursor::StoredCursors::default(),
        out: tx,
        shutdown: shutdown.clone(),
        start_no: 1,
        registry: std::sync::Arc::default(),
    });

    tokio::time::sleep(STEP_DOWN_AFTER * 3).await;
    assert!(!levels.has_changed().unwrap(), "a pinned level stepped");
    let report = control.report();
    assert_eq!(report["level"], "medium");
    assert_eq!(report["pinned"], true);
    assert_eq!(report["over_budget"], true);
    let eps = report["eps"].as_u64().unwrap();
    assert!((18..=20).contains(&eps), "{eps} eps");
    assert!(report["last_step"].is_null());

    shutdown.cancel();
    running.await.unwrap().unwrap();
    drained.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_level_whose_sources_cannot_be_built_keeps_the_level_running() {
    let collection: CollectionSection =
        serde_json::from_value(serde_json::json!({ "budget": { "eps": 10 } })).unwrap();
    let control = LevelControl::new(&collection, Selection::ByLevel);
    let build: BuildLevel = Arc::new(|level| match level {
        Level::Low => Err("no level file".into()),
        Level::Medium | Level::High => Ok(vec![fake_at(level)]),
    });
    let source = LeveledSource::new(Arc::clone(&control), build, vec![fake_at(Level::Medium)]);
    let shutdown = CancellationToken::new();
    let (tx, mut rx) = mpsc::channel::<Envelope>(1024);
    let drained = tokio::spawn(async move { while rx.recv().await.is_some() {} });
    control.spawn(shutdown.clone());
    let running = source.spawn(SourceCtx {
        cursors: Cursors::default(),
        stored: agent_core::cursor::StoredCursors::default(),
        out: tx,
        shutdown: shutdown.clone(),
        start_no: 1,
        registry: std::sync::Arc::default(),
    });

    tokio::time::sleep(STEP_DOWN_AFTER + Duration::from_secs(30)).await;
    let report = control.report();
    assert_eq!(
        report["level"], "medium",
        "the heartbeat names the level running"
    );
    assert_eq!(report["over_budget"], true);
    assert!(
        report["last_step"]["reason"]
            .as_str()
            .unwrap()
            .ends_with("not applied: its sources could not be built")
    );
    assert_eq!(*control.subscribe().borrow(), Level::Medium);

    shutdown.cancel();
    running.await.unwrap().unwrap();
    drained.await.unwrap();
}

/// Sends the stored cursor of `STREAM` once its owner has stored one, as a cursor file writer does.
///
/// Notifies each time it looks.
struct StoredWatcher(Arc<tokio::sync::Notify>);

impl Source for StoredWatcher {
    fn name(&self) -> &'static str {
        "default"
    }

    fn owns(&self, stream: &StreamId) -> bool {
        stream.0 == STREAM
    }

    fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
        let looked = Arc::clone(&self.0);
        tokio::spawn(async move {
            let stream = StreamId(STREAM.into());
            let seen = loop {
                if let Some(cursor) = ctx.stored.get(&stream) {
                    break cursor;
                }
                looked.notify_one();
                tokio::select! {
                    () = ctx.shutdown.cancelled() => return Ok(()),
                    () = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            };
            let envelope = Envelope {
                stream,
                record: None,
                cursor: seen,
                start_no: ctx.start_no,
            };
            let _ = ctx.out.send(envelope).await;
            ctx.shutdown.cancelled().await;
            Ok(())
        })
    }
}

#[tokio::test]
async fn a_source_a_level_starts_sees_what_the_pipeline_stores_after_it_started() {
    let collection = CollectionSection::default();
    let control = LevelControl::new(&collection, Selection::ByLevel);
    let looked = Arc::new(tokio::sync::Notify::new());
    let watcher: Arc<dyn Source> = Arc::new(StoredWatcher(Arc::clone(&looked)));
    let again = Arc::clone(&watcher);
    let build: BuildLevel = Arc::new(move |_| Ok(vec![Arc::clone(&again)]));
    let source = LeveledSource::new(Arc::clone(&control), build, vec![watcher]);
    let stored = Arc::new(std::sync::Mutex::new(Cursors::default()));
    let shutdown = CancellationToken::new();
    let (tx, mut rx) = mpsc::channel::<Envelope>(16);
    let running = source.spawn(SourceCtx {
        cursors: Cursors::default(),
        stored: agent_core::cursor::StoredCursors::shared(Arc::clone(&stored)),
        out: tx,
        shutdown: shutdown.clone(),
        start_no: 1,
        registry: std::sync::Arc::default(),
    });
    tokio::time::timeout(WAIT, looked.notified())
        .await
        .expect("the inner source never looked for its cursor");
    let cursor = Cursor(Bytes::from_static(b"stored"));
    stored
        .lock()
        .unwrap()
        .insert(StreamId(STREAM.into()), cursor.clone());
    let seen = tokio::time::timeout(WAIT, rx.recv())
        .await
        .expect("the inner source never saw the stored cursor")
        .unwrap();
    assert_eq!(seen.cursor, cursor);
    shutdown.cancel();
    running.await.unwrap().unwrap();
}

/// Sends one record a start, then fails, as a `journalctl` that can't read its cursor does.
struct Failing {
    /// The start number and resumed position of every start.
    starts: Arc<Mutex<Vec<(u32, u64)>>>,
}

impl Source for Failing {
    fn name(&self) -> &'static str {
        "failing"
    }

    fn owns(&self, stream: &StreamId) -> bool {
        stream.0 == "fake:failing"
    }

    fn spawn(&self, ctx: SourceCtx) -> JoinHandle<Result<(), SourceError>> {
        let starts = Arc::clone(&self.starts);
        tokio::spawn(async move {
            if ctx.shutdown.is_cancelled() {
                return Ok(());
            }
            let stream = StreamId("fake:failing".into());
            let from = ctx.cursors.get(&stream);
            let n = from
                .and_then(|c| <[u8; 8]>::try_from(c.0.as_ref()).ok())
                .map_or_default(u64::from_le_bytes);
            starts.lock().unwrap().push((ctx.start_no, n));
            let envelope = Envelope {
                stream,
                record: Some(record(n + 1)),
                cursor: Cursor(Bytes::copy_from_slice(&(n + 1).to_le_bytes())),
                start_no: ctx.start_no,
            };
            let _ = ctx.out.send(envelope).await;
            Err(SourceError {
                source_name: "failing".into(),
                message: "no such cursor".into(),
            })
        })
    }
}

#[tokio::test(start_paused = true)]
async fn a_source_that_keeps_failing_starts_again_alone_and_never_holds_up_the_rest() {
    let control = LevelControl::new(&CollectionSection::default(), Selection::Fixed);
    let starts: Arc<Mutex<Vec<(u32, u64)>>> = Arc::default();
    let sources: Vec<Arc<dyn Source>> = vec![
        fake_at(Level::Low),
        Arc::new(Failing {
            starts: Arc::clone(&starts),
        }),
    ];
    let build: BuildLevel = Arc::new(|_| Err("never built again".into()));
    let source = LeveledSource::new(control, build, sources);
    let shutdown = CancellationToken::new();
    let registry = Arc::new(SourceRegistry::default());
    let (tx, mut rx) = mpsc::channel::<Envelope>(1024);
    let running = source.spawn(SourceCtx {
        cursors: Cursors::default(),
        stored: agent_core::cursor::StoredCursors::default(),
        out: tx,
        shutdown: shutdown.clone(),
        start_no: 7,
        registry: Arc::clone(&registry),
    });
    // Each record of the healthy source comes 0.5 s after the one before, whatever the other does.
    let (mut last, mut longest, mut healthy, mut other) =
        (Instant::now(), Duration::ZERO, Vec::new(), Vec::new());
    let until = Instant::now() + Duration::from_mins(20);
    while Instant::now() < until {
        let envelope = rx.recv().await.unwrap();
        let n = u64::from_le_bytes(<[u8; 8]>::try_from(envelope.cursor.0.as_ref()).unwrap());
        if envelope.stream.0 == STREAM {
            longest = longest.max(last.elapsed());
            last = Instant::now();
            healthy.push(n);
        } else {
            other.push(n);
        }
    }
    // A start is noted before its failure is counted.
    let failed = || registry.find("failing").unwrap().snapshot("failing").errors;
    for _ in 0..100 {
        if failed() == starts.lock().unwrap().len() as u64 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    shutdown.cancel();
    running.await.unwrap().unwrap();
    assert!(longest <= Duration::from_secs(1), "held up for {longest:?}");
    assert!(healthy.iter().copied().eq(1..=healthy.len() as u64));
    assert!(healthy.len() > 2300, "{} in 20 minutes", healthy.len());
    assert!(
        other.iter().copied().eq(1..=other.len() as u64),
        "{other:?}"
    );

    let starts = starts.lock().unwrap().clone();
    let resumed: Vec<(u32, u64)> = (0..starts.len() as u64).map(|n| (7, n)).collect();
    assert_eq!(
        starts, resumed,
        "from its last cursor, under the same number"
    );
    // 0.5 s doubled to 5 minutes, half jittered, over 20 minutes.
    assert!((10..=20).contains(&starts.len()), "{}", starts.len());
    assert!(other.len() >= starts.len() - 1, "{} records", other.len());
    let counts = registry.find("failing").unwrap().snapshot("failing");
    assert_eq!(counts.errors, starts.len() as u64);
    assert_eq!(counts.last_error.as_deref(), Some("no such cursor"));
}
