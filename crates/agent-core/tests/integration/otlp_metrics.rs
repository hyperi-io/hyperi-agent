// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/otlp_metrics.rs
// Purpose:   The metrics push uses the OTLP sink's connection, headers and resource
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A collector that takes the sink's logs takes the agent's metrics too, on the same address with
//! the same headers, under the resource the logs name. The push installs the process's one global
//! recorder, so each protocol is its own test and nextest gives each a process.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use agent_core::config::{HostMetricsSection, MetricsSection};
use agent_core::http_sink::{ProxySetting, TlsSettings};
use agent_core::metrics::{Export, Run, record_send};
use agent_core::otlp_sink::{OtlpProtocol, OtlpSink, OtlpSinkConfig};
use agent_core::pipeline::PipelineStats;
use agent_core::record::{Labels, Record, SourceInfo};
use agent_core::sink::{Delivery, Sink};
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::post;
use opentelemetry_proto::tonic::collector::logs::v1::logs_service_server::{
    LogsService, LogsServiceServer,
};
use opentelemetry_proto::tonic::collector::logs::v1::{
    ExportLogsServiceRequest, ExportLogsServiceResponse,
};
use opentelemetry_proto::tonic::collector::metrics::v1::metrics_service_server::{
    MetricsService, MetricsServiceServer,
};
use opentelemetry_proto::tonic::collector::metrics::v1::{
    ExportMetricsServiceRequest, ExportMetricsServiceResponse,
};
use opentelemetry_proto::tonic::common::v1::KeyValue;
use opentelemetry_proto::tonic::common::v1::any_value::Value;
use opentelemetry_proto::tonic::metrics::v1::{Metric, metric, number_data_point};
use prost::Message as _;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::common::{agent, eventually, host};

/// One metrics export the collector took, and the tenant header it came with.
#[derive(Clone)]
struct Taken {
    request: ExportMetricsServiceRequest,
    tenant: Option<String>,
}

#[derive(Clone, Default)]
struct Seen {
    metrics: Arc<Mutex<Vec<Taken>>>,
    logs: Arc<AtomicUsize>,
}

impl Seen {
    fn metrics(&self) -> Vec<Taken> {
        self.metrics
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn note_metrics(&self, request: ExportMetricsServiceRequest, tenant: Option<String>) {
        self.metrics
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Taken { request, tenant });
    }
}

struct Grpc(Seen);

#[tonic::async_trait]
impl LogsService for Grpc {
    async fn export(
        &self,
        _: tonic::Request<ExportLogsServiceRequest>,
    ) -> Result<tonic::Response<ExportLogsServiceResponse>, tonic::Status> {
        self.0.logs.fetch_add(1, Ordering::Relaxed);
        Ok(tonic::Response::new(ExportLogsServiceResponse::default()))
    }
}

#[tonic::async_trait]
impl MetricsService for Grpc {
    async fn export(
        &self,
        request: tonic::Request<ExportMetricsServiceRequest>,
    ) -> Result<tonic::Response<ExportMetricsServiceResponse>, tonic::Status> {
        let tenant = request
            .metadata()
            .get("x-tenant")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        self.0.note_metrics(request.into_inner(), tenant);
        Ok(tonic::Response::new(ExportMetricsServiceResponse::default()))
    }
}

async fn http_logs(State(seen): State<Seen>) -> axum::response::Response {
    seen.logs.fetch_add(1, Ordering::Relaxed);
    ok()
}

async fn http_metrics(
    State(seen): State<Seen>,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    let tenant = headers
        .get("x-tenant")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    seen.note_metrics(
        ExportMetricsServiceRequest::decode(&body[..]).unwrap(),
        tenant,
    );
    ok()
}

fn ok() -> axum::response::Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/x-protobuf")],
        Vec::new(),
    )
        .into_response()
}

/// A local collector for logs and metrics over `protocol`: its base URL, and what it saw.
async fn collector(protocol: OtlpProtocol) -> (String, Seen) {
    let seen = Seen::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    match protocol {
        OtlpProtocol::Grpc => {
            tokio::spawn(
                tonic::transport::Server::builder()
                    .add_service(LogsServiceServer::new(Grpc(seen.clone())))
                    .add_service(MetricsServiceServer::new(Grpc(seen.clone())))
                    .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener)),
            );
        }
        OtlpProtocol::Http => {
            let app = Router::new()
                .route("/v1/logs", post(http_logs))
                .route("/v1/metrics", post(http_metrics))
                .with_state(seen.clone());
            tokio::spawn(async move { axum::serve(listener, app).await });
        }
    }
    (url, seen)
}

fn text(attributes: &[KeyValue], name: &str) -> Option<String> {
    attributes
        .iter()
        .find(|kv| kv.key == name)
        .and_then(|kv| kv.value.as_ref())
        .and_then(|v| match v.value.as_ref()? {
            Value::StringValue(text) => Some(text.clone()),
            _ => None,
        })
}

/// The last export's metric called `name`.
fn metric_named(seen: &Seen, name: &str) -> Option<Metric> {
    seen.metrics()
        .iter()
        .rev()
        .flat_map(|t| &t.request.resource_metrics)
        .flat_map(|r| &r.scope_metrics)
        .flat_map(|s| &s.metrics)
        .find(|m| m.name == name)
        .cloned()
}

/// The total of a cumulative sum's integer or floating point data point labelled `label`.
fn sum_of(metric: &Metric, label: (&str, &str)) -> Option<i64> {
    let Some(metric::Data::Sum(sum)) = &metric.data else {
        return None;
    };
    let point = sum
        .data_points
        .iter()
        .find(|p| text(&p.attributes, label.0).as_deref() == Some(label.1))?;
    match point.value? {
        number_data_point::Value::AsInt(n) => Some(n),
        number_data_point::Value::AsDouble(_) => None,
    }
}

fn record() -> Record {
    Record {
        id: "id0".into(),
        time: Some(time::OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap()),
        collected: time::OffsetDateTime::UNIX_EPOCH,
        host: host(),
        agent: agent(),
        source: SourceInfo {
            kind: "file".into(),
            name: "logs".into(),
        },
        labels: Labels::default(),
        sequence: None,
        event: serde_json::json!({ "message": "line 0" }),
    }
}

async fn metrics_arrive_on_the_sinks_connection(protocol: OtlpProtocol) {
    let (url, seen) = collector(protocol).await;
    let sink = OtlpSink::new(
        &OtlpSinkConfig {
            endpoint: url,
            protocol,
            headers: vec![("x-tenant".into(), "blue".into())],
            gzip: false,
            timeout: Duration::from_secs(5),
            tls: TlsSettings::default(),
            proxy: ProxySetting::None,
        },
        &host(),
        &agent(),
    )
    .unwrap();
    let connection = sink
        .otlp_connection()
        .expect("an OTLP sink has a connection to share");
    let deadline = Instant::now() + Duration::from_secs(5);
    assert_eq!(
        sink.deliver(&[record()], deadline).await,
        Delivery::Delivered
    );

    let stats = Arc::new(PipelineStats::default());
    let logs = stats.sources.source("logs");
    for _ in 0..4 {
        logs.note_read();
    }
    stats.record_delivery(3);
    let config = MetricsSection {
        host: HostMetricsSection {
            enabled: false,
            ..HostMetricsSection::default()
        },
        ..MetricsSection::default()
    };
    let stop = CancellationToken::new();
    let mut export = Export::default();
    let sampling = export
        .run(
            &Run {
                config: &config,
                transport: "otlp",
                otlp: Some(&connection),
                sink: None,
            },
            &stats,
            stop.clone(),
        )
        .await;
    assert!(sampling.is_some(), "an OTLP sink is sampled");
    record_send("otlp", Duration::from_millis(30));
    stop.cancel();
    export.finish(&stats).await;

    assert!(
        eventually(Duration::from_secs(10), || !seen.metrics().is_empty()).await,
        "no metrics reached the collector the sink sends its logs to"
    );
    assert_eq!(seen.logs.load(Ordering::Relaxed), 1, "the logs export");
    let exports = seen.metrics();
    assert!(
        exports.iter().all(|t| t.tenant.as_deref() == Some("blue")),
        "the sink's headers go with every metrics export"
    );
    let resource = exports
        .last()
        .and_then(|t| t.request.resource_metrics.first())
        .and_then(|r| r.resource.as_ref())
        .expect("a resource");
    let attributes = &resource.attributes;
    let want = [
        ("service.name", "hyperi-agent"),
        ("service.version", agent_core::VERSION),
        ("service.instance.id", "test"),
        ("host.name", "test-host"),
        ("os.type", std::env::consts::OS),
    ];
    for (name, value) in want {
        assert_eq!(text(attributes, name).as_deref(), Some(value), "{name}");
    }

    let received = metric_named(&seen, "records_received_total").expect("records received");
    assert_eq!(received.unit, "1");
    assert_eq!(sum_of(&received, ("source", "logs")), Some(4));
    let delivered = metric_named(&seen, "records_delivered_total").expect("records delivered");
    assert_eq!(sum_of(&delivered, ("transport", "otlp")), Some(3));
    for name in [
        "transport_send_duration_seconds",
        "pipeline_oldest_unread_age_seconds",
        "pipeline_last_delivery_timestamp_seconds",
    ] {
        let found = metric_named(&seen, name).unwrap_or_else(|| panic!("no {name}"));
        assert_eq!(found.unit, "s", "{name}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_arrive_on_a_grpc_sinks_connection() {
    metrics_arrive_on_the_sinks_connection(OtlpProtocol::Grpc).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_arrive_on_an_http_sinks_connection() {
    metrics_arrive_on_the_sinks_connection(OtlpProtocol::Http).await;
}
