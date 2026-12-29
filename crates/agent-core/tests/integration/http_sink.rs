// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/http_sink.rs
// Purpose:   HTTP sink against a real local receiver, alone and in the pipeline
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::assert_matches;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use agent_core::file_tail::Start;
use agent_core::http_sink::{Auth, Body, Endpoint, HttpSink, HttpSinkConfig};
use agent_core::pipeline::PipelineConfig;
use agent_core::record::Record;
use agent_core::sink::{Delivery, Sink};
use axum::Router;
use axum::http::StatusCode;
use axum::response::Redirect;
use axum::routing::{any, post};
use tokio::time::Instant;

use crate::common::{
    Fixture, WAIT, append, closed_port, eventually, lines, messages, pipeline_config, self_signed,
    whole_lines,
};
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

/// A loopback URL that refuses connections while the socket is kept.
fn closed_url() -> (tokio::net::TcpSocket, String) {
    let (socket, address) = closed_port();
    (socket, format!("http://{address}/ingest"))
}

fn records(n: usize) -> Vec<Record> {
    (0..n)
        .map(|i| Record {
            id: format!("r{i}"),
            time: None,
            collected: time::OffsetDateTime::UNIX_EPOCH,
            stamp: agent_core::record::Interned::new(agent_core::record::Stamp {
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
            }),
            labels: agent_core::record::Interned::default(),
            tags: agent_core::tags::Tags::default(),
            sequence: None,
            threat: None,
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
    let shapes: Vec<&str> = requests.iter().map(|r| r.shape).collect();
    assert_eq!(
        shapes,
        ["object", "object", "array", "array", "lines", "lines"]
    );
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
    let (_closed, url) = closed_url();
    let answer = sink(vec![endpoint(&url), endpoint(&receiver.url)])
        .deliver(&records(2), Instant::now() + Duration::from_secs(5))
        .await;
    assert_eq!(answer, Delivery::Delivered);
    assert_eq!(receiver.stored().len(), 2);
}

#[tokio::test]
async fn each_endpoint_gets_its_own_credential_and_all_get_the_headers() {
    let (busy, takes) = (Receiver::start().await, Receiver::start().await);
    busy.answer(|_| Answer::Status(503));
    let to = |receiver: &Receiver, auth| Endpoint {
        url: receiver.url.clone(),
        auth,
    };
    let basic = Auth::Basic {
        user: "u".into(),
        password: "p".into(),
    };
    let mut config = HttpSinkConfig::new(vec![
        to(&busy, Auth::Bearer("first".into())),
        to(&takes, basic),
    ]);
    config.headers = vec![("x-tenant".into(), "blue".into())];
    let answer = HttpSink::new(config)
        .unwrap()
        .deliver(&records(1), Instant::now() + Duration::from_secs(5))
        .await;
    assert_eq!(answer, Delivery::Delivered);
    for (receiver, authorization) in [(busy, "Bearer first"), (takes, "Basic dTpw")] {
        let [request] = &receiver.requests()[..] else {
            panic!("{authorization}: {:?}", receiver.requests())
        };
        assert_eq!(request.authorization.as_deref(), Some(authorization));
        assert_eq!(request.tenant.as_deref(), Some("blue"), "{authorization}");
    }
}

#[tokio::test]
async fn a_refused_credential_is_held_unless_another_endpoint_takes_the_batch() {
    let refuses = Receiver::start().await;
    refuses.answer(|_| Answer::Status(401));
    let accepts = Receiver::start().await;

    let answer = sink(vec![endpoint(&refuses.url)])
        .deliver(&records(1), Instant::now() + Duration::from_secs(5))
        .await;
    assert_matches!(answer, Delivery::Hold { .. });

    let answer = sink(vec![endpoint(&refuses.url), endpoint(&accepts.url)])
        .deliver(&records(2), Instant::now() + Duration::from_secs(5))
        .await;
    assert_eq!(answer, Delivery::Delivered);
    assert_eq!(accepts.stored().len(), 2);

    let (_closed, url) = closed_url();
    let answer = sink(vec![endpoint(&refuses.url), endpoint(&url)])
        .deliver(&records(1), Instant::now() + Duration::from_secs(5))
        .await;
    assert!(
        matches!(answer, Delivery::Retry { .. }),
        "a down endpoint beside a refusing one is still worth retrying soon: {answer:?}"
    );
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
    assert_matches!(answer, Delivery::Reject { .. });
    assert!(
        backup.requests().is_empty(),
        "a rejected batch was sent to the next endpoint"
    );
}

#[tokio::test]
async fn each_status_is_stored_retried_held_or_rejected_as_documented() {
    let receiver = Receiver::start().await;
    let statuses = [
        ("delivered", vec![200, 201, 204]),
        // 202 says accepted, which is not stored.
        ("retry", vec![202, 206, 408, 429, 500, 502, 503, 504]),
        ("hold", vec![401, 403, 404, 405, 407]),
        ("reject", vec![400, 413, 422]),
    ];
    for (want, codes) in statuses {
        for code in codes {
            receiver.answer(move |_| Answer::Status(code));
            let answer = sink(vec![endpoint(&receiver.url)])
                .deliver(&records(1), Instant::now() + WAIT)
                .await;
            assert_eq!(name(&answer), want, "{code}: {answer:?}");
        }
    }
}

const fn name(answer: &Delivery) -> &'static str {
    match answer {
        Delivery::Delivered => "delivered",
        Delivery::Retry { .. } => "retry",
        Delivery::Hold { .. } => "hold",
        Delivery::Unconfirmed { .. } => "unconfirmed",
        Delivery::Reject { .. } => "reject",
    }
}

/// An intake over TLS for `localhost` on `versions`, answering every request 200. Returns its
/// URL and its certificate as PEM.
async fn tls_intake(
    versions: &[&'static tokio_rustls::rustls::SupportedProtocolVersion],
) -> (String, String) {
    use tokio::io::AsyncWriteExt as _;
    use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let issued = self_signed(vec!["localhost".to_owned()]);
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der()));
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let config = tokio_rustls::rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![issued.cert.der().clone()], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                while crate::route::request_body(&mut stream).await.is_some() {
                    let ok = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
                    if stream.write_all(ok).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (
        format!("https://localhost:{port}/ingest"),
        issued.cert.pem(),
    )
}

#[tokio::test]
async fn a_tls_intake_is_trusted_by_its_ca_and_tls12_needs_the_exception() {
    use tokio_rustls::rustls::version::{TLS12, TLS13};

    let dir = tempfile::tempdir().unwrap();
    let pem = |name: &str, text: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        path
    };
    let (current, current_ca) = tls_intake(&[&TLS13]).await;
    let (old, old_ca) = tls_intake(&[&TLS12]).await;
    let current_ca = pem("current.pem", &current_ca);
    let old_ca = pem("old.pem", &old_ca);
    let tls12 = || {
        let exception =
            serde_json::json!({ "name": "hub", "reason": "TLS 1.2 only", "versions": "tls12" });
        Some(serde_json::from_value(exception).unwrap())
    };
    let cases = [
        (&current, &current_ca, None, "delivered"),
        (&current, &old_ca, None, "hold"),
        (&old, &old_ca, None, "hold"),
        (&old, &old_ca, tls12(), "delivered"),
        (&old, &current_ca, tls12(), "hold"),
    ];
    for (case, (url, ca, exception, want)) in cases.into_iter().enumerate() {
        let mut config = HttpSinkConfig::new(vec![endpoint(url)]);
        config.tls.extra_ca = vec![ca.clone()];
        config.tls.exclusive = true;
        config.tls.exception = exception;
        let answer = HttpSink::new(config)
            .unwrap()
            .deliver(&records(1), Instant::now() + WAIT)
            .await;
        assert_eq!(name(&answer), want, "case {case}: {answer:?}");
    }
}

#[tokio::test]
async fn a_hung_receiver_is_a_retry_at_the_deadline() {
    let receiver = Receiver::start().await;
    receiver.answer(|_| Answer::Hang);
    let started = Instant::now();
    let answer = sink(vec![endpoint(&receiver.url)])
        .deliver(&records(1), Instant::now() + Duration::from_millis(300))
        .await;
    assert_matches!(answer, Delivery::Retry { .. });
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "took {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_hung_endpoint_leaves_the_next_one_time_to_answer() {
    let hung = Receiver::start().await;
    hung.answer(|_| Answer::Hang);
    let working = Receiver::start().await;
    let answer = sink(vec![endpoint(&hung.url), endpoint(&working.url)])
        .deliver(&records(2), Instant::now() + Duration::from_secs(2))
        .await;
    assert_eq!(answer, Delivery::Delivered);
    assert_eq!(working.stored().len(), 2);
}

/// A receiver whose three redirecting routes all point at `/landed`, and how many requests
/// `/landed` has seen.
async fn redirecting_receiver() -> (String, Arc<AtomicUsize>) {
    let landed = Arc::new(AtomicUsize::new(0));
    let hits = Arc::clone(&landed);
    let app = Router::new()
        .route("/see-other", post(|| async { Redirect::to("/landed") }))
        .route(
            "/temporary",
            post(|| async { Redirect::temporary("/landed") }),
        )
        .route(
            "/permanent",
            post(|| async { Redirect::permanent("/landed") }),
        )
        .route(
            "/landed",
            any(move || {
                let hits = Arc::clone(&hits);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, landed)
}

#[tokio::test]
async fn a_redirect_is_never_followed_and_never_counts_as_stored() {
    let (base, landed) = redirecting_receiver().await;
    for route in ["see-other", "temporary", "permanent"] {
        let answer = sink(vec![endpoint(&format!("{base}/{route}"))])
            .deliver(&records(1), Instant::now() + Duration::from_secs(5))
            .await;
        assert!(
            matches!(answer, Delivery::Hold { .. }),
            "/{route}: {answer:?}"
        );
    }
    assert_eq!(
        landed.load(Ordering::SeqCst),
        0,
        "a redirect target was requested"
    );
}

#[tokio::test]
async fn a_retry_reason_names_the_url_once_and_never_its_credentials() {
    let (_closed, url) = closed_url();
    let url = url.replace("http://", "http://svc:hunter2@");
    let answer = sink(vec![endpoint(&url)])
        .deliver(&records(1), Instant::now() + Duration::from_secs(5))
        .await;
    let Delivery::Retry { reason, .. } = answer else {
        panic!("not a retry: {answer:?}")
    };
    assert!(!reason.contains("hunter2"), "{reason}");
    assert_eq!(reason.matches("127.0.0.1").count(), 1, "{reason}");
}

fn http_pipeline_config() -> PipelineConfig {
    PipelineConfig {
        // A 200 seen after the attempt timeout is sent again, and most of these tests want each
        // record once.
        attempt_timeout: Duration::from_secs(5),
        probe_after_rejects: 50,
        ..pipeline_config()
    }
}

/// [`http_pipeline_config`], alone and with a spool, which sends through a loop of its own.
fn both_ways(fixture: &Fixture) -> [PipelineConfig; 2] {
    let spooled = PipelineConfig {
        spool: fixture.spooled(4096).spool,
        ..http_pipeline_config()
    };
    [http_pipeline_config(), spooled]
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
    assert!(eventually(WAIT, || messages(&receiver.stored()).len() >= 30).await);
    assert!(eventually(WAIT, || rejected(&fixture).len() >= 2).await);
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
    let resent = || -> usize {
        let after = &receiver.requests()[before..];
        after.iter().map(|r| r.records).sum()
    };
    assert!(eventually(WAIT, || resent() > 0).await);
    tokio::time::sleep(Duration::from_millis(400)).await;
    running.stop().await;
    assert_eq!(
        resent(),
        1,
        "only the start record should be sent after the restart"
    );
}

fn rejected(fixture: &Fixture) -> Vec<String> {
    whole_lines(&fixture.rejects())
        .iter()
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
    for spool in [0, 1] {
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

        let [alone, spooled] = both_ways(&fixture);
        let running = fixture.start_with(
            fixture.tail_config("*.log"),
            Arc::new(sink(vec![endpoint(&receiver.url)])),
            if spool == 1 { spooled } else { alone },
        );
        assert!(
            eventually(WAIT, || receiver.requests().len() >= 3).await,
            "spool {spool}: the start record was not tried again"
        );
        assert!(
            rejected(&fixture).is_empty(),
            "spool {spool}: records were rejected before the endpoint accepted the start record"
        );
        assert_eq!(receiver.stored(), Vec::new(), "spool {spool}");

        accepting.store(true, Ordering::SeqCst);
        let all_in = || messages(&receiver.stored()).len() >= 25;
        assert!(eventually(WAIT, all_in).await, "spool {spool}");
        running.stop().await;
        assert_eq!(messages(&receiver.stored()), lines("x", 0..25));
        assert_eq!(rejected(&fixture), Vec::<String>::new(), "spool {spool}");
    }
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
    assert!(eventually(WAIT, || messages(&receiver.stored()).len() >= 200).await);
    running.stop().await;
    assert_eq!(messages(&receiver.stored()), lines("y", 0..200));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hung_or_failing_receiver_does_not_hold_up_shutdown() {
    // (answer, the backoff, stop_grace), each wait the stop must not sit out far past `WAIT`. A
    // backoff pause has nothing to deliver, so it does not wait out the grace.
    let long = WAIT * 10;
    let cases = [
        (
            Answer::Hang,
            Duration::from_millis(10),
            Duration::from_secs(1),
        ),
        (Answer::Status(503), long, long),
    ];
    for (answer, backoff, grace) in cases {
        let fixture = Fixture::new();
        let receiver = Receiver::start().await;
        let answered = answer.clone();
        receiver.answer(move |_| answered.clone());
        append(&fixture.log("app.log"), &lines("z", 0..10));

        let running = fixture.start_with(
            fixture.tail_config("*.log"),
            Arc::new(sink(vec![endpoint(&receiver.url)])),
            PipelineConfig {
                attempt_timeout: long,
                backoff_min: backoff,
                backoff_max: backoff,
                stop_grace: grace,
                ..http_pipeline_config()
            },
        );
        assert!(
            eventually(WAIT, || !receiver.requests().is_empty()).await,
            "{answer:?}: nothing was sent"
        );
        let started = Instant::now();
        running.stop().await;
        assert!(
            started.elapsed() < WAIT,
            "{answer:?}: shutdown took {:?}",
            started.elapsed()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_streams_start_survives_a_kill_while_the_sink_is_down() {
    let fixture = Fixture::new();
    let receiver = Receiver::start().await;
    let up = Arc::new(AtomicBool::new(false));
    let gate = Arc::clone(&up);
    receiver.answer(move |_| {
        Answer::Status(if gate.load(Ordering::SeqCst) {
            200
        } else {
            503
        })
    });
    let log = fixture.log("app.log");
    append(&log, &lines("old", 0..5));
    let mut tail = fixture.tail_config("*.log");
    tail.start = Start::Now;

    let running = fixture.start_with(
        tail.clone(),
        Arc::new(sink(vec![endpoint(&receiver.url)])),
        http_pipeline_config(),
    );
    assert!(
        eventually(WAIT, || !fixture.stored_streams().is_empty()).await,
        "the stream's starting position was not stored while the sink was down"
    );
    // More lines than one batch holds, so the buffer fills while the start record retries.
    append(&log, &lines("between", 0..30));
    tokio::time::sleep(Duration::from_millis(200)).await;
    running.kill().await;

    up.store(true, Ordering::SeqCst);
    let running = fixture.start_with(
        tail,
        Arc::new(sink(vec![endpoint(&receiver.url)])),
        http_pipeline_config(),
    );
    // At least once: a batch resent after a slow answer arrives twice, so lines are counted
    // once each.
    let distinct = |stored: Vec<String>| {
        let mut seen = std::collections::HashSet::new();
        stored
            .into_iter()
            .filter(|m| seen.insert(m.clone()))
            .collect::<Vec<_>>()
    };
    assert!(eventually(WAIT, || distinct(messages(&receiver.stored())).len() >= 30).await);
    running.stop().await;
    assert_eq!(
        distinct(messages(&receiver.stored())),
        lines("between", 0..30)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_credential_waits_the_longest_backoff_and_loses_nothing() {
    let fixture = Fixture::new();
    let receiver = Receiver::start().await;
    let refused = Arc::new(AtomicBool::new(false));
    let gate = Arc::clone(&refused);
    receiver.answer(move |_| {
        Answer::Status(if gate.load(Ordering::SeqCst) {
            401
        } else {
            200
        })
    });
    let running = fixture.start_with(
        fixture.tail_config("*.log"),
        Arc::new(sink(vec![endpoint(&receiver.url)])),
        PipelineConfig {
            backoff_min: Duration::from_millis(10),
            backoff_max: Duration::from_millis(200),
            ..http_pipeline_config()
        },
    );
    assert!(eventually(WAIT, || !receiver.requests().is_empty()).await);

    refused.store(true, Ordering::SeqCst);
    append(&fixture.log("app.log"), &lines("c", 0..20));
    let (before, started) = (receiver.requests().len(), Instant::now());
    tokio::time::sleep(Duration::from_millis(500)).await;
    let attempts = (receiver.requests().len() - before) as u128;
    let waited = started.elapsed().as_millis();
    // One may have been on its way as the clock started, and one follows each whole backoff.
    assert!(
        attempts <= waited / 200 + 2,
        "{attempts} attempts in {waited} ms against a 200 ms longest backoff"
    );
    assert_eq!(rejected(&fixture), Vec::<String>::new());

    refused.store(false, Ordering::SeqCst);
    assert!(eventually(WAIT, || messages(&receiver.stored()).len() >= 20).await);
    running.stop().await;
    assert_eq!(messages(&receiver.stored()), lines("c", 0..20));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_endpoint_is_probed_after_the_configured_number_of_rejected_records() {
    for spool in [0, 1] {
        let fixture = Fixture::new();
        let receiver = Receiver::start().await;
        let refusing = Arc::new(AtomicBool::new(false));
        let gate = Arc::clone(&refusing);
        receiver.answer(move |_| {
            Answer::Status(if gate.load(Ordering::SeqCst) {
                400
            } else {
                200
            })
        });
        let [alone, spooled] = both_ways(&fixture);
        let log = fixture.log("app.log");
        append(&log, &lines("first", 0..1));
        let running = fixture.start_with(
            fixture.tail_config("*.log"),
            Arc::new(sink(vec![endpoint(&receiver.url)])),
            PipelineConfig {
                probe_after_rejects: 3,
                ..if spool == 1 { spooled } else { alone }
            },
        );
        let first_in = || messages(&receiver.stored()).len() == 1;
        assert!(eventually(WAIT, first_in).await, "spool {spool}");

        refusing.store(true, Ordering::SeqCst);
        append(&log, &lines("r", 0..20));
        assert!(eventually(WAIT, || rejected(&fixture).len() >= 3).await);
        let probed = receiver.requests().len();
        assert!(
            eventually(WAIT, || receiver.requests().len() >= probed + 2).await,
            "spool {spool}: the endpoint was not probed"
        );
        assert_eq!(
            rejected(&fixture),
            lines("r", 0..3),
            "spool {spool}: the probe is refused after three rejected records, so no more are written"
        );

        refusing.store(false, Ordering::SeqCst);
        let all_in = || messages(&receiver.stored()).len() >= 18;
        assert!(eventually(WAIT, all_in).await, "spool {spool}");
        running.stop().await;
        let want = [lines("first", 0..1), lines("r", 3..20)].concat();
        assert_eq!(messages(&receiver.stored()), want, "spool {spool}");
        assert_eq!(rejected(&fixture), lines("r", 0..3), "spool {spool}");
    }
}
