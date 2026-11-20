// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/http_sink.rs
// Purpose:   HTTP sink against a real local receiver, alone and in the pipeline
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use agent_core::http_sink::{Auth, Body, Endpoint, HttpSink, HttpSinkConfig};
use agent_core::pipeline::PipelineConfig;
use agent_core::record::{Labels, Record};
use agent_core::sink::{Delivery, Sink};
use tokio::time::Instant;

use crate::common::{Fixture, append, eventually, lines, messages, pipeline_config};
use crate::receiver::{Answer, Receiver};

fn sink(endpoints: Vec<Endpoint>) -> HttpSink {
    HttpSink::new(HttpSinkConfig::new(endpoints)).unwrap()
}

fn endpoint(url: &str) -> Endpoint {
    Endpoint {
        url: url.to_owned(),
        auth: Auth::None,
    }
}

/// A loopback URL nothing listens on.
async fn closed_url() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/ingest", listener.local_addr().unwrap());
    drop(listener);
    url
}

fn records(n: usize) -> Vec<Record> {
    (0..n)
        .map(|i| Record {
            id: format!("r{i}"),
            time: None,
            collected: time::OffsetDateTime::UNIX_EPOCH,
            host: agent_core::record::Host {
                id: None,
                name: "h".into(),
                os: "linux".into(),
                via: None,
            },
            agent: agent_core::record::AgentInfo {
                version: "0".into(),
                id: "a".into(),
            },
            source: agent_core::record::SourceInfo {
                kind: "file".into(),
                name: "t".into(),
            },
            labels: Labels::default(),
            event: serde_json::json!({ "message": format!("m{i}") }),
        })
        .collect()
}

#[tokio::test]
async fn every_body_shape_arrives_intact_with_and_without_gzip() {
    let receiver = Receiver::start().await;
    let batch = records(3);
    for body in [Body::EventsObject, Body::Array, Body::Ndjson] {
        for gzip in [true, false] {
            let mut config = HttpSinkConfig::new(vec![Endpoint {
                url: receiver.url.clone(),
                auth: Auth::Bearer("tok".into()),
            }]);
            config.body = body;
            config.gzip = gzip;
            let answer = HttpSink::new(config)
                .unwrap()
                .deliver(&batch, Instant::now() + Duration::from_secs(5))
                .await;
            assert_eq!(answer, Delivery::Delivered, "{body:?} gzip={gzip}");
        }
    }
    let stored = receiver.stored();
    assert_eq!(stored.len(), 18);
    assert!(
        stored.chunks(3).all(|c| c == batch.as_slice()),
        "a body shape changed the records"
    );
    let requests = receiver.requests();
    assert_eq!(requests.iter().filter(|r| r.gzip).count(), 3);
    assert!(
        requests
            .iter()
            .all(|r| r.authorization.as_deref() == Some("Bearer tok"))
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.content_type == "application/x-ndjson")
            .count(),
        2
    );
}

#[tokio::test]
async fn a_down_endpoint_fails_over_to_the_next() {
    let receiver = Receiver::start().await;
    let answer = sink(vec![endpoint(&closed_url().await), endpoint(&receiver.url)])
        .deliver(&records(2), Instant::now() + Duration::from_secs(5))
        .await;
    assert_eq!(answer, Delivery::Delivered);
    assert_eq!(receiver.stored().len(), 2);
}

#[tokio::test]
async fn retry_after_comes_back_from_a_429_and_a_reject_stops_the_failover() {
    let busy = Receiver::start().await;
    busy.answer(|_| Answer::StatusRetryAfter(429, 9));
    let answer = sink(vec![endpoint(&busy.url)])
        .deliver(&records(1), Instant::now() + Duration::from_secs(5))
        .await;
    assert!(
        matches!(answer, Delivery::Retry { after: Some(d), .. } if d == Duration::from_secs(9)),
        "got {answer:?}"
    );

    let refuses = Receiver::start().await;
    refuses.answer(|_| Answer::Status(400));
    let backup = Receiver::start().await;
    let answer = sink(vec![endpoint(&refuses.url), endpoint(&backup.url)])
        .deliver(&records(1), Instant::now() + Duration::from_secs(5))
        .await;
    assert!(matches!(answer, Delivery::Reject { .. }), "got {answer:?}");
    assert!(
        backup.requests().is_empty(),
        "a rejected batch was sent to the next endpoint"
    );
}

#[tokio::test]
async fn a_hung_receiver_is_a_retry_at_the_deadline() {
    let receiver = Receiver::start().await;
    receiver.answer(|_| Answer::Hang);
    let started = Instant::now();
    let answer = sink(vec![endpoint(&receiver.url)])
        .deliver(&records(1), Instant::now() + Duration::from_millis(300))
        .await;
    assert!(matches!(answer, Delivery::Retry { .. }), "got {answer:?}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "took {:?}",
        started.elapsed()
    );
}

fn http_pipeline_config() -> PipelineConfig {
    PipelineConfig {
        attempt_timeout: Duration::from_millis(500),
        probe_after_rejects: 50,
        ..pipeline_config()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_record_is_narrowed_out_and_everything_else_is_stored() {
    let fixture = Fixture::new();
    let receiver = Receiver::start().await;
    receiver.answer(|batch| {
        let bad = batch.iter().any(|r| {
            r.event["message"]
                .as_str()
                .is_some_and(|m| m.starts_with("bad"))
        });
        Answer::Status(if bad { 400 } else { 200 })
    });
    let mut written = lines("good", 0..30);
    written.insert(4, "bad-a".into());
    written.insert(19, "bad-b".into());
    append(&fixture.log("app.log"), &written);

    let running = fixture.start_with(
        fixture.tail_config("*.log"),
        Arc::new(sink(vec![endpoint(&receiver.url)])),
        http_pipeline_config(),
    );
    assert!(
        eventually(Duration::from_secs(10), || messages(&receiver.stored())
            .len()
            >= 30)
        .await
    );
    assert!(eventually(Duration::from_secs(5), || rejected(&fixture).len() >= 2).await);
    running.stop().await;

    assert_eq!(messages(&receiver.stored()), lines("good", 0..30));
    assert_eq!(rejected(&fixture), vec!["bad-a", "bad-b"]);

    // The cursor moved past both: a restart sends nothing again.
    let before = receiver.requests().len();
    let running = fixture.start_with(
        fixture.tail_config("*.log"),
        Arc::new(sink(vec![endpoint(&receiver.url)])),
        http_pipeline_config(),
    );
    tokio::time::sleep(Duration::from_millis(400)).await;
    running.stop().await;
    let resent: usize = receiver.requests()[before..]
        .iter()
        .map(|r| r.records)
        .sum();
    assert_eq!(
        resent, 1,
        "only the start record should be sent after the restart"
    );
}

fn rejected(fixture: &Fixture) -> Vec<String> {
    std::fs::read_to_string(fixture.rejects())
        .unwrap_or_default()
        .lines()
        .map(|l| {
            serde_json::from_str::<serde_json::Value>(l).unwrap()["record"]["event"]["message"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_endpoint_that_refuses_everything_drains_nothing_into_the_reject_file() {
    let fixture = Fixture::new();
    let receiver = Receiver::start().await;
    let accepting = Arc::new(AtomicBool::new(false));
    let gate = Arc::clone(&accepting);
    receiver.answer(move |_| {
        Answer::Status(if gate.load(Ordering::SeqCst) {
            200
        } else {
            400
        })
    });
    append(&fixture.log("app.log"), &lines("x", 0..25));

    let running = fixture.start_with(
        fixture.tail_config("*.log"),
        Arc::new(sink(vec![endpoint(&receiver.url)])),
        http_pipeline_config(),
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        rejected(&fixture).is_empty(),
        "records were rejected before the endpoint accepted the start record"
    );
    assert_eq!(receiver.stored(), Vec::new());

    accepting.store(true, Ordering::SeqCst);
    assert!(
        eventually(Duration::from_secs(10), || messages(&receiver.stored())
            .len()
            >= 25)
        .await
    );
    running.stop().await;
    assert_eq!(messages(&receiver.stored()), lines("x", 0..25));
    assert_eq!(rejected(&fixture), Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_receiver_loses_nothing_once_it_recovers() {
    let fixture = Fixture::new();
    let receiver = Receiver::start().await;
    let recovered = Arc::new(AtomicBool::new(false));
    let gate = Arc::clone(&recovered);
    receiver.answer(move |_| {
        if gate.load(Ordering::SeqCst) {
            Answer::Status(200)
        } else {
            Answer::Status(503)
        }
    });

    let log = fixture.log("app.log");
    let running = fixture.start_with(
        fixture.tail_config("*.log"),
        Arc::new(sink(vec![endpoint(&receiver.url)])),
        http_pipeline_config(),
    );
    for chunk in lines("y", 0..200).chunks(20) {
        append(&log, chunk);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(receiver.stored(), Vec::new());

    recovered.store(true, Ordering::SeqCst);
    assert!(
        eventually(Duration::from_secs(15), || messages(&receiver.stored())
            .len()
            >= 200)
        .await
    );
    running.stop().await;
    assert_eq!(messages(&receiver.stored()), lines("y", 0..200));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hung_receiver_does_not_hold_up_shutdown() {
    let fixture = Fixture::new();
    let receiver = Receiver::start().await;
    receiver.answer(|_| Answer::Hang);
    append(&fixture.log("app.log"), &lines("z", 0..10));

    let running = fixture.start_with(
        fixture.tail_config("*.log"),
        Arc::new(sink(vec![endpoint(&receiver.url)])),
        http_pipeline_config(),
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    let started = Instant::now();
    running.stop().await;
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "shutdown took {:?}",
        started.elapsed()
    );
}
