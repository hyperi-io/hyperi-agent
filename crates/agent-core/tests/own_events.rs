// Project:   hyperi-agent
// File:      crates/agent-core/tests/own_events.rs
// Purpose:   The agent's own warnings reach the sink once it is back, and never loop
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The agent's own warnings reach the sink once it is back, and never loop.
//!
//! One test binary, because the log layer it installs is the process's global subscriber.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once, PoisonError};
use std::time::Duration;

use agent_core::cursor::CursorStore;
use agent_core::file_sink::{NdjsonFile, Rotation};
use agent_core::own_events::{self, OwnEventsLayer, OwnEventsSource};
use agent_core::pipeline::{Pipeline, PipelineConfig, PipelineStats};
use agent_core::record::{AgentInfo, Host, Interned, Record, SourceInfo};
use agent_core::sink::{Delivery, DeliveryFuture, Sink};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::Layer;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// A sink that refuses every batch while `down` is set, and keeps what it accepts.
struct Flaky {
    down: AtomicBool,
    /// When it first refused a batch, and how long after that it last did.
    refused: Mutex<Option<(Instant, Duration)>>,
    stored: Mutex<Vec<Record>>,
}

impl Sink for Flaky {
    fn deliver<'a>(&'a self, batch: &'a [Record], _deadline: Instant) -> DeliveryFuture<'a> {
        Box::pin(async move {
            if self.down.load(Ordering::SeqCst) {
                let mut refused = self.refused.lock().unwrap();
                let first = refused.map_or_else(Instant::now, |(first, _)| first);
                *refused = Some((first, first.elapsed()));
                drop(refused);
                return Delivery::Retry {
                    after: None,
                    reason: "connection refused".into(),
                };
            }
            self.stored
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(batch.iter().cloned());
            Delivery::Delivered
        })
    }
}

impl Flaky {
    /// What the agent sent about itself, as (kind, message).
    fn own(&self) -> Vec<(String, String)> {
        self.stored
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|r| &*r.stamp.source.kind == "agent" && &*r.stamp.source.name == "log")
            .map(|r| {
                (
                    r.event["kind"].as_str().unwrap_or_default().to_owned(),
                    r.event["message"].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect()
    }

    fn stored(&self) -> usize {
        self.stored
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

fn host() -> Host {
    Host {
        id: None,
        name: "test-host".into(),
        os: std::env::consts::OS.into(),
        via: None,
    }
}

fn agent() -> AgentInfo {
    AgentInfo {
        version: agent_core::VERSION.into(),
        id: "test".into(),
    }
}

fn start_record() -> Record {
    Record {
        id: "start".into(),
        time: None,
        collected: time::OffsetDateTime::now_utc(),
        stamp: agent_core::record::Interned::new(agent_core::record::Stamp {
            host: host(),
            agent: agent(),
            source: SourceInfo {
                kind: "agent".into(),
                name: "start".into(),
            },
        }),
        labels: Interned::default(),
        tags: agent_core::tags::Tags::default(),
        sequence: None,
        threat: None,
        event: serde_json::json!({ "message": "agent started" }),
    }
}

async fn eventually(limit: Duration, mut check: impl FnMut() -> bool) -> bool {
    let until = Instant::now() + limit;
    while Instant::now() < until {
        if check() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    check()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_warning_raised_while_the_sink_is_down_arrives_when_it_is_back_and_nothing_loops() {
    static LOG: Once = Once::new();
    LOG.call_once(|| {
        tracing_subscriber::registry()
            .with(OwnEventsLayer::new(own_events::global()).with_filter(LevelFilter::INFO))
            .init();
    });
    let dir = tempfile::tempdir().unwrap();
    let sink = Arc::new(Flaky {
        down: AtomicBool::new(true),
        refused: Mutex::default(),
        stored: Mutex::new(Vec::new()),
    });
    let pipeline = Pipeline::new(
        vec![Arc::new(OwnEventsSource::new(
            own_events::global(),
            host(),
            agent(),
        ))],
        Arc::clone(&sink) as Arc<dyn Sink>,
        CursorStore::open(dir.path().join("cursors")).unwrap(),
        NdjsonFile::new(
            dir.path().join("rejects.ndjson"),
            Rotation {
                max_bytes: u64::MAX,
                keep: 1,
            },
        ),
        start_record(),
        PipelineConfig {
            max_wait: Duration::from_millis(20),
            backoff_min: Duration::from_millis(10),
            backoff_max: Duration::from_millis(50),
            stop_grace: Duration::from_secs(2),
            sink_failing_after: Duration::from_millis(200),
            ..PipelineConfig::default()
        },
        Arc::new(PipelineStats::default()),
    );
    let shutdown = CancellationToken::new();
    let started = Instant::now();
    let task = tokio::spawn(pipeline.run(shutdown.clone()));

    // Down for several multiples of the time after which the agent warns, however slow its start.
    let refused_for = || (*sink.refused.lock().unwrap()).map_or(Duration::ZERO, |(_, last)| last);
    let is_long = || refused_for() > Duration::from_millis(600);
    assert!(
        eventually(Duration::from_secs(90), is_long).await,
        "the sink was not asked"
    );
    assert_eq!(sink.stored(), 0, "nothing is stored while the sink is down");

    sink.down.store(false, Ordering::SeqCst);
    let down = started.elapsed();
    assert!(
        eventually(Duration::from_secs(90), || sink
            .own()
            .iter()
            .any(|(kind, _)| kind == "sink_failing"))
        .await,
        "the sink-down warning never arrived: {:?}",
        sink.own()
    );

    // Whatever the agent logs about delivery after that doesn't come back as more records.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let own = sink.own();
    let failing = own
        .iter()
        .filter(|(kind, _)| kind == "sink_failing")
        .count();
    let most = down.as_millis() / 200 + 1;
    assert!(
        (1..=most).contains(&(failing as u128)),
        "an outage of {down:?} with a 200 ms limit warns once each 200 ms: {own:?}"
    );
    for (_, message) in &own {
        assert!(
            !message.contains("delivery failed") && !message.contains("not delivered"),
            "a delivery failure was sent as a record: {message}"
        );
    }
    // A warning raised by a delivery would be sent, and would raise the next.
    assert!(
        own.iter().all(|(kind, _)| kind == "sink_failing"),
        "only the sink-down warning is sent: {own:?}"
    );
    let settled = sink.stored();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(sink.stored(), settled, "records keep arriving: a loop");

    shutdown.cancel();
    task.await.unwrap().unwrap();
}
