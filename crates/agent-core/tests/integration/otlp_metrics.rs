// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/otlp_metrics.rs
// Purpose:   The metrics push uses the OTLP sink's connection, headers and resource
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A collector that takes an OTLP sink's logs takes the agent's metrics too, on the same address
//! with the same headers, under the resource the logs name. With `metrics.otlp` the metrics go to
//! their own collector while the logs go to another sink. The push installs the process's one
//! global recorder, so each scenario and protocol is its own test and nextest gives each a
//! process.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use agent_core::config::{HostMetricsSection, MetricsSection};
use agent_core::http_sink::{Auth, Endpoint, HttpSink, HttpSinkConfig, ProxySetting, TlsSettings};
use agent_core::metrics::{Export, Run, record_send};
use agent_core::otlp_sink::{OtlpConnection, OtlpProtocol, OtlpSink, OtlpSinkConfig, connect};
use agent_core::pipeline::PipelineStats;
use agent_core::record::{Record, SourceInfo};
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
use opentelemetry_proto::tonic::metrics::v1::{Metric, NumberDataPoint, metric, number_data_point};
use prost::Message as _;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::common::{agent, eventually, host};
use crate::receiver::Receiver;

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
        event: serde_json::json!({ "message": "line 0" }),
    }
}

fn otlp_config(url: String, protocol: OtlpProtocol) -> OtlpSinkConfig {
    OtlpSinkConfig {
        endpoint: url,
        protocol,
        headers: vec![("x-tenant".into(), "blue".into())],
        gzip: false,
        timeout: Duration::from_secs(5),
        tls: TlsSettings::default(),
        proxy: ProxySetting::None,
    }
}

/// Samples the agent's counts and one send time over `connection`, then flushes. `transport` is
/// the type of the sink the logs go to.
async fn export_metrics(connection: &OtlpConnection, transport: &'static str) {
    let stats = Arc::new(PipelineStats::default());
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
                transport,
                otlp: Some(connection),
                destination: None,
                cert: None,
                platform: None,
            },
            &stats,
            stop.clone(),
        )
        .await;
    assert!(
        sampling.is_some(),
        "a run with an OTLP destination is sampled"
    );
    let logs = stats.sources.source("logs");
    for _ in 0..4 {
        logs.note_read();
    }
    record_send(transport, Duration::from_millis(30));
    stop.cancel();
    export.finish(&stats).await;
}

/// What the collector took: the headers, the resource, the names, units and totals.
async fn assert_metrics(seen: &Seen, transport: &str) {
    assert!(
        eventually(Duration::from_secs(10), || !seen.metrics().is_empty()).await,
        "no metrics reached the collector"
    );
    let exports = seen.metrics();
    assert!(
        exports.iter().all(|t| t.tenant.as_deref() == Some("blue")),
        "the connection's headers go with every metrics export"
    );
    let resource = exports
        .last()
        .and_then(|t| t.request.resource_metrics.first())
        .and_then(|r| r.resource.as_ref())
        .expect("a resource");
    let attributes = &resource.attributes;
    // OpenTelemetry names macOS darwin, which the sink's resource and scalo's detector both send.
    let os_type = if cfg!(target_os = "macos") {
        "darwin"
    } else {
        std::env::consts::OS
    };
    let want = [
        ("service.name", "hyperi-agent"),
        ("service.version", agent_core::VERSION),
        ("service.instance.id", "test"),
        ("host.name", "test-host"),
        ("os.type", os_type),
    ];
    for (name, value) in want {
        assert_eq!(text(attributes, name).as_deref(), Some(value), "{name}");
    }

    let received = metric_named(seen, "records_received_total").expect("records received");
    assert_eq!(received.unit, "1");
    assert_eq!(sum_of(&received, ("source", "logs")), Some(4));
    let delivered = metric_named(seen, "records_delivered_total").expect("records delivered");
    assert_eq!(sum_of(&delivered, ("transport", transport)), Some(3));
    for name in [
        "transport_send_duration_seconds",
        "agent_pipeline_oldest_unread_age_seconds",
        "agent_pipeline_last_delivery_timestamp_seconds",
    ] {
        let found = metric_named(seen, name).unwrap_or_else(|| panic!("no {name}"));
        assert_eq!(found.unit, "s", "{name}");
    }
}

/// The sink is OTLP, and the metrics share its connection.
async fn metrics_arrive_on_the_sinks_connection(protocol: OtlpProtocol) {
    let (url, seen) = collector(protocol).await;
    let sink = OtlpSink::new(&otlp_config(url, protocol), &host(), &agent()).unwrap();
    let connection = sink
        .otlp_connection()
        .expect("an OTLP sink has a connection to share");
    let deadline = Instant::now() + Duration::from_secs(5);
    assert_eq!(
        sink.deliver(&[record()], deadline).await,
        Delivery::Delivered
    );
    export_metrics(&connection, "otlp").await;
    assert_metrics(&seen, "otlp").await;
    assert_eq!(seen.logs.load(Ordering::Relaxed), 1, "the logs export");
}

/// The sink is HTTP, and `metrics.otlp` names a collector of its own.
async fn metrics_go_to_their_own_collector(protocol: OtlpProtocol) {
    let (url, seen) = collector(protocol).await;
    let intake = Receiver::start().await;
    let sink = HttpSink::new(HttpSinkConfig::new(vec![Endpoint {
        url: intake.url.clone(),
        auth: Auth::None,
    }]))
    .unwrap();
    assert!(
        sink.otlp_connection().is_none(),
        "an HTTP sink has no OTLP connection to share"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    assert_eq!(
        sink.deliver(&[record()], deadline).await,
        Delivery::Delivered
    );
    let connection = connect(&otlp_config(url, protocol), &host(), &agent()).unwrap();
    export_metrics(&connection, "http").await;
    assert_metrics(&seen, "http").await;

    assert_eq!(
        seen.logs.load(Ordering::Relaxed),
        0,
        "the logs went to the HTTP sink, not the metrics collector"
    );
    assert_eq!(
        intake.requests().len(),
        1,
        "the HTTP sink took its log batch and no metrics"
    );
    assert_eq!(intake.stored().len(), 1);
}

/// The host's series reach the collector, and a source's queue depth goes with the source. Each
/// round waits for an export, which is ten seconds away at most.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_ends_the_queue_depth_of_a_source_it_removes() {
    let (url, seen) = collector(OtlpProtocol::Grpc).await;
    let connection = connect(&otlp_config(url, OtlpProtocol::Grpc), &host(), &agent()).unwrap();
    let config = MetricsSection {
        interval_secs: 10,
        ..MetricsSection::default()
    };
    let mut export = Export::default();
    let labelled = |name: &str, label: (&str, &str)| {
        let metric = metric_named(&seen, name)?;
        let Some(metric::Data::Gauge(gauge)) = metric.data else {
            return None;
        };
        let of = |p: &NumberDataPoint| text(&p.attributes, label.0).as_deref() == Some(label.1);
        Some((metric.unit, gauge.data_points.iter().any(of)))
    };
    let depth = |source: &str| labelled("agent_source_queue_depth", ("source", source));
    let there = |unit: &str| Some((unit.to_owned(), true));
    let stats = Arc::new(PipelineStats::default());
    for (source, gone) in [("logs", None), ("web", Some("logs"))] {
        let run = Run {
            config: &config,
            transport: "otlp",
            otlp: Some(&connection),
            destination: None,
            cert: None,
            platform: None,
        };
        let stop = CancellationToken::new();
        let sampling = export.run(&run, &stats, stop.clone()).await.unwrap();
        stats.sources.source(source).note_read();
        let is_sent = || {
            let is_used = labelled(
                "system.filesystem.usage",
                ("system.filesystem.state", "used"),
            );
            depth(source) == there("1") && is_used == there("By")
        };
        assert!(
            eventually(Duration::from_secs(40), is_sent).await,
            "{source}: {:?}",
            depth(source)
        );
        if let Some(gone) = gone {
            assert_eq!(depth(gone), Some(("1".to_owned(), false)), "{gone}");
        }
        stop.cancel();
        sampling.await.unwrap();
    }
    let last = PipelineStats::default();
    last.sources.source("last").note_read();
    export.finish(&last).await;
    let has_last = || depth("last") == there("1");
    assert!(
        eventually(Duration::from_secs(5), has_last).await,
        "the last push has the depths"
    );
}

/// The value of a gauge's one data point.
fn gauge_of(metric: &Metric) -> Option<f64> {
    let Some(metric::Data::Gauge(gauge)) = &metric.data else {
        return None;
    };
    match gauge.data_points.first()?.value? {
        number_data_point::Value::AsDouble(n) => Some(n),
        #[allow(clippy::cast_precision_loss, reason = "a date in seconds")]
        number_data_point::Value::AsInt(n) => Some(n as f64),
    }
}

/// A reload from an HTTP sink with a client certificate to an OTLP sink with none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_splits_the_counts_by_sink_and_ends_the_certificate_series() {
    let (url, seen) = collector(OtlpProtocol::Grpc).await;
    let connection = connect(&otlp_config(url, OtlpProtocol::Grpc), &host(), &agent()).unwrap();
    let stats = Arc::new(PipelineStats::default());
    let config = MetricsSection {
        host: HostMetricsSection {
            enabled: false,
            ..HostMetricsSection::default()
        },
        ..MetricsSection::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let pem = dir.path().join("id.pem");
    std::fs::write(
        &pem,
        crate::common::self_signed(vec!["a".into()]).cert.pem(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pem, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let cert = Arc::new(agent_core::cert_health::CertWatch::new(vec![pem]));
    assert!(cert.window().is_some());

    let mut export = Export::default();
    for (transport, cert, delivered) in [("http", Some(&cert), 3), ("otlp", None, 2)] {
        let run = Run {
            config: &config,
            transport,
            otlp: Some(&connection),
            destination: None,
            cert,
            platform: None,
        };
        let stop = CancellationToken::new();
        let sampling = export.run(&run, &stats, stop.clone()).await.unwrap();
        stats.record_delivery(delivered);
        stop.cancel();
        sampling.await.unwrap();
    }
    export.finish(&stats).await;
    assert!(eventually(crate::common::WAIT, || !seen.metrics().is_empty()).await);
    let delivered = metric_named(&seen, "records_delivered_total").expect("records delivered");
    assert_eq!(sum_of(&delivered, ("transport", "http")), Some(3));
    assert_eq!(sum_of(&delivered, ("transport", "otlp")), Some(2));
    let expiry = metric_named(&seen, "agent_tls_client_cert_expiry_timestamp_seconds")
        .expect("the certificate series");
    assert_eq!(gauge_of(&expiry), Some(0.0), "{expiry:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_arrive_on_a_grpc_sinks_connection() {
    metrics_arrive_on_the_sinks_connection(OtlpProtocol::Grpc).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_arrive_on_an_http_sinks_connection() {
    metrics_arrive_on_the_sinks_connection(OtlpProtocol::Http).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_otlp_over_grpc_leaves_the_http_sink_with_the_logs_alone() {
    metrics_go_to_their_own_collector(OtlpProtocol::Grpc).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_otlp_over_http_leaves_the_http_sink_with_the_logs_alone() {
    metrics_go_to_their_own_collector(OtlpProtocol::Http).await;
}
