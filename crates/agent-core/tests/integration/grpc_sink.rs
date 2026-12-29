// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/grpc_sink.rs
// Purpose:   The gRPC sink against a Vector PushEvents server on loopback
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_core::grpc_sink::{GrpcSink, GrpcSinkConfig};
use agent_core::record::{Record, SourceInfo};
use agent_core::sink::{Delivery, Sink};
use scalo::transport::vector_compat::proto::vector::vector_server::{Vector, VectorServer};
use scalo::transport::vector_compat::proto::vector::{
    HealthCheckRequest, HealthCheckResponse, PushEventsRequest, PushEventsResponse, ServingStatus,
};
use tokio::time::Instant;

use crate::common::{agent, closed_port, host};

/// What a receiver does with every push.
#[derive(Debug, Clone, Copy)]
pub enum Answer {
    Store,
    Refuse(tonic::Code),
    Hang,
}

/// Each event a receiver stored, as its protobuf bytes.
pub type Events = Arc<Mutex<Vec<Vec<u8>>>>;

struct Receiver {
    answer: Answer,
    events: Events,
}

#[tonic::async_trait]
impl Vector for Receiver {
    async fn push_events(
        &self,
        request: tonic::Request<PushEventsRequest>,
    ) -> Result<tonic::Response<PushEventsResponse>, tonic::Status> {
        match self.answer {
            Answer::Store => {}
            Answer::Refuse(code) => return Err(tonic::Status::new(code, "refused")),
            Answer::Hang => std::future::pending().await,
        }
        let events = request.into_inner().events;
        let stored = events.iter().map(prost::Message::encode_to_vec);
        self.events.lock().unwrap().extend(stored);
        Ok(tonic::Response::new(PushEventsResponse {}))
    }

    async fn health_check(
        &self,
        _request: tonic::Request<HealthCheckRequest>,
    ) -> Result<tonic::Response<HealthCheckResponse>, tonic::Status> {
        Ok(tonic::Response::new(HealthCheckResponse {
            status: ServingStatus::Serving.into(),
        }))
    }
}

/// Starts a receiver on a loopback port. Returns its URL and the events it stores.
pub async fn receiver(answer: Answer) -> (String, Events) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let events = Events::default();
    let service = VectorServer::new(Receiver {
        answer,
        events: Arc::clone(&events),
    })
    .accept_compressed(tonic::codec::CompressionEncoding::Gzip);
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(service)
            .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener)),
    );
    (url, events)
}

fn sink(url: &str) -> GrpcSink {
    GrpcSink::new(&GrpcSinkConfig {
        url: url.into(),
        connect_timeout: Duration::from_secs(2),
        tls: agent_core::http_sink::TlsSettings::default(),
    })
    .unwrap()
}

fn records(n: usize) -> Vec<Record> {
    (0..n)
        .map(|i| Record {
            id: format!("g{i}"),
            time: None,
            collected: time::OffsetDateTime::UNIX_EPOCH,
            stamp: agent_core::record::Interned::new(agent_core::record::Stamp {
                host: host(),
                agent: agent(),
                source: SourceInfo {
                    kind: "file".into(),
                    name: "logs".into(),
                },
            }),
            labels: agent_core::record::Interned::default(),
            tags: agent_core::tags::Tags::default(),
            sequence: None,
            threat: None,
            event: serde_json::json!({ "message": format!("line {i}") }),
        })
        .collect()
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_reaches_the_receiver_as_one_event_per_record() {
    let (url, events) = receiver(Answer::Store).await;
    let answer = sink(&url).deliver(&records(3), soon()).await;
    assert_eq!(answer, Delivery::Delivered);
    let stored = events.lock().unwrap().clone();
    assert_eq!(stored.len(), 3);
    for (i, event) in stored.iter().enumerate() {
        let text = String::from_utf8_lossy(event);
        for part in [format!("g{i}"), format!("line {i}")] {
            assert!(text.contains(&part), "event {i} has no {part:?}: {text:?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_receiver_that_never_answers_is_a_retry_at_the_deadline() {
    let (url, _) = receiver(Answer::Hang).await;
    let deadline = Instant::now() + Duration::from_millis(300);
    let (sink, batch) = (sink(&url), records(1));
    // Far under the other tests' 90 s wait, which an attempt could pass long after its deadline.
    let bound = Duration::from_secs(5);
    let answer = tokio::time::timeout(bound, sink.deliver(&batch, deadline)).await;
    let answer = answer.expect("the attempt outlived its deadline");
    assert!(matches!(answer, Delivery::Retry { .. }), "{answer:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_rejects_a_wrong_receiver_holds_and_a_dead_one_retries() {
    for (refuse, wanted) in [
        (tonic::Code::InvalidArgument, "reject"),
        (tonic::Code::Unauthenticated, "hold"),
        (tonic::Code::Unavailable, "retry"),
    ] {
        let (url, events) = receiver(Answer::Refuse(refuse)).await;
        let got = match sink(&url).deliver(&records(2), soon()).await {
            Delivery::Reject { .. } => "reject",
            Delivery::Hold { .. } => "hold",
            Delivery::Unconfirmed { .. } => "unconfirmed",
            Delivery::Retry { .. } => "retry",
            Delivery::Delivered => "delivered",
        };
        assert_eq!(got, wanted, "{refuse:?}");
        assert!(events.lock().unwrap().is_empty());
    }

    let (_closed, address) = closed_port();
    let closed = format!("http://{address}");
    let answer = sink(&closed).deliver(&records(1), soon()).await;
    assert!(
        matches!(answer, Delivery::Retry { .. }),
        "a closed port: {answer:?}"
    );
}

/// A receiver over TLS for `localhost`. Returns its URL, the events it stores and its
/// certificate as PEM.
async fn tls_receiver() -> (String, Events, String) {
    use tonic::transport::{Identity, Server, ServerTlsConfig};

    let issued = crate::common::self_signed(vec!["localhost".to_owned()]);
    let cert_pem = issued.cert.pem();
    let tls = ServerTlsConfig::new().identity(Identity::from_pem(
        &cert_pem,
        issued.signing_key.serialize_pem(),
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    let events = Events::default();
    let service = VectorServer::new(Receiver {
        answer: Answer::Store,
        events: Arc::clone(&events),
    })
    .accept_compressed(tonic::codec::CompressionEncoding::Gzip);
    tokio::spawn(
        Server::builder()
            .tls_config(tls)
            .unwrap()
            .add_service(service)
            .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener)),
    );
    (url, events, cert_pem)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extra_ca_adds_to_the_host_roots_and_exclusive_trusts_only_the_listed_ones() {
    let (url, events, cert_pem) = tls_receiver().await;
    let other = crate::common::self_signed(vec!["localhost".to_owned()]);
    let dir = tempfile::tempdir().unwrap();
    let pem = |name: &str, text: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        path
    };
    let (ca, unrelated) = (
        pem("ca.pem", &cert_pem),
        pem("other.pem", &other.cert.pem()),
    );
    let sink_with = |extra_ca: Vec<&std::path::Path>, exclusive: bool| {
        GrpcSink::new(&GrpcSinkConfig {
            url: url.clone(),
            connect_timeout: Duration::from_secs(2),
            tls: agent_core::http_sink::TlsSettings {
                extra_ca: extra_ca
                    .into_iter()
                    .map(std::path::Path::to_path_buf)
                    .collect(),
                exclusive,
                client_identity: None,
                ..agent_core::http_sink::TlsSettings::default()
            },
        })
        .unwrap()
    };
    for (extra_ca, exclusive, delivered) in [
        (vec![ca.as_path()], false, true),
        (vec![ca.as_path()], true, true),
        (vec![unrelated.as_path()], true, false),
        (vec![unrelated.as_path()], false, false),
        (vec![], false, false),
    ] {
        let answer = sink_with(extra_ca.clone(), exclusive)
            .deliver(&records(1), soon())
            .await;
        assert_eq!(
            answer == Delivery::Delivered,
            delivered,
            "extra_ca {extra_ca:?}, exclusive {exclusive}: {answer:?}"
        );
    }
    assert_eq!(events.lock().unwrap().len(), 2);
}
