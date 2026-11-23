// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/grpc_sink.rs
// Purpose:   The gRPC sink against a Vector PushEvents server on loopback
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use agent_core::grpc_sink::{GrpcSink, GrpcSinkConfig};
use agent_core::record::{Labels, Record, SourceInfo};
use agent_core::sink::{Delivery, Sink};
use scalo::transport::vector_compat::proto::vector::vector_server::{Vector, VectorServer};
use scalo::transport::vector_compat::proto::vector::{
    HealthCheckRequest, HealthCheckResponse, PushEventsRequest, PushEventsResponse, ServingStatus,
};
use tokio::time::Instant;

use crate::common::{agent, host};

/// A receiver that stores events, or answers every push with `refuse`.
struct Receiver {
    refuse: Option<tonic::Code>,
    events: Arc<AtomicUsize>,
}

#[tonic::async_trait]
impl Vector for Receiver {
    async fn push_events(
        &self,
        request: tonic::Request<PushEventsRequest>,
    ) -> Result<tonic::Response<PushEventsResponse>, tonic::Status> {
        if let Some(code) = self.refuse {
            return Err(tonic::Status::new(code, "refused"));
        }
        let events = request.into_inner().events.len();
        self.events.fetch_add(events, Ordering::SeqCst);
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

/// Starts a receiver on a loopback port. Returns its URL and the count of events it stored.
pub async fn receiver(refuse: Option<tonic::Code>) -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let events = Arc::new(AtomicUsize::new(0));
    let service = VectorServer::new(Receiver {
        refuse,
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
            host: host(),
            agent: agent(),
            source: SourceInfo {
                kind: "file".into(),
                name: "logs".into(),
            },
            labels: Labels::default(),
            sequence: None,
            event: serde_json::json!({ "message": format!("line {i}") }),
        })
        .collect()
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_reaches_the_receiver_as_one_event_per_record() {
    let (url, events) = receiver(None).await;
    let answer = sink(&url).deliver(&records(3), soon()).await;
    assert_eq!(answer, Delivery::Delivered);
    assert_eq!(events.load(Ordering::SeqCst), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_rejects_a_wrong_receiver_holds_and_a_dead_one_retries() {
    for (refuse, wanted) in [
        (tonic::Code::InvalidArgument, "reject"),
        (tonic::Code::Unauthenticated, "hold"),
        (tonic::Code::Unavailable, "retry"),
    ] {
        let (url, events) = receiver(Some(refuse)).await;
        let got = match sink(&url).deliver(&records(2), soon()).await {
            Delivery::Reject { .. } => "reject",
            Delivery::Hold { .. } => "hold",
            Delivery::Retry { .. } => "retry",
            Delivery::Delivered => "delivered",
        };
        assert_eq!(got, wanted, "{refuse:?}");
        assert_eq!(events.load(Ordering::SeqCst), 0);
    }

    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", listener.local_addr().unwrap())
    };
    let answer = sink(&closed).deliver(&records(1), soon()).await;
    assert!(
        matches!(answer, Delivery::Retry { .. }),
        "a closed port: {answer:?}"
    );
}
