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

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use agent_core::config::{CollectionSection, HostMetricsSection, MetricsSection, SourceSection};
use agent_core::host::{Disk, DiskWork, Extras, HostReading, Mount, Space};
use agent_core::http_sink::{Auth, Endpoint, HttpSink, HttpSinkConfig, ProxySetting, TlsSettings};
use agent_core::metrics::{Export, Run, record_send};
use agent_core::otlp_sink::{OtlpConnection, OtlpProtocol, OtlpSink, OtlpSinkConfig, connect};
use agent_core::pipeline::PipelineStats;
use agent_core::platform::{
    BuildError, DefaultPaths, Detected, HostFacts, Platform, UnsupportedSource,
};
use agent_core::record::{AgentInfo, Host, Record, SourceInfo};
use agent_core::rules::NoiseFilter;
use agent_core::sink::{Delivery, Sink};
use agent_core::source::Source;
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
use opentelemetry_proto::tonic::metrics::v1::{
    AggregationTemporality, Metric, metric, number_data_point,
};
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
        self.metrics.lock().unwrap().clone()
    }

    /// Forgets the metrics it took so far.
    fn clear(&self) {
        self.metrics.lock().unwrap().clear();
    }

    fn note_metrics(&self, request: ExportMetricsServiceRequest, tenant: Option<String>) {
        self.metrics.lock().unwrap().push(Taken { request, tenant });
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
        header_files: BTreeMap::new(),
        stored_count: None,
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
                services: None,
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
    // It records once more as it stops, and the last push has to come after that.
    sampling.unwrap().await.unwrap();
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

    for name in ["records_received_total", "records_delivered_total"] {
        let metric = metric_named(seen, name).expect(name);
        let Some(metric::Data::Sum(sum)) = &metric.data else {
            panic!("{metric:?}")
        };
        let is_cumulative = sum.aggregation_temporality() == AggregationTemporality::Cumulative;
        assert!(sum.is_monotonic && is_cumulative, "{metric:?}");
    }
    let received = metric_named(seen, "records_received_total").expect("records received");
    assert_eq!(received.unit, "");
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

/// A host with one disk and one filesystem. The disk has read 512 bytes more each time it is asked,
/// and the host says it started a second later.
struct OneDisk {
    booted: SystemTime,
    hosts: AtomicU64,
    disks: AtomicU64,
}

/// The last export's bytes read and written, their one start and when they were read.
fn disk_of(seen: &Seen) -> Option<(Vec<i64>, SystemTime, SystemTime)> {
    let metric = metric_named(seen, "system.disk.io")?;
    let Some(metric::Data::Sum(sum)) = &metric.data else {
        panic!("{metric:?}")
    };
    assert!(sum.is_monotonic && metric.unit == "By", "{metric:?}");
    assert_eq!(
        sum.aggregation_temporality(),
        AggregationTemporality::Cumulative
    );
    let first = sum.data_points.first()?;
    let (start, read) = (first.start_time_unix_nano, first.time_unix_nano);
    assert!(
        sum.data_points.len() == 2
            && sum.data_points.iter().all(|p| {
                (p.start_time_unix_nano, p.time_unix_nano) == (start, read)
                    && text(&p.attributes, "system.device.name").as_deref() == Some("sda")
            }),
        "{metric:?}"
    );
    let bytes = ["read", "write"].map(|way| sum_of(&metric, ("disk.io.direction", way)));
    let at = |nanos| SystemTime::UNIX_EPOCH + Duration::from_nanos(nanos);
    Some((bytes.into_iter().flatten().collect(), at(start), at(read)))
}

impl Platform for OneDisk {
    fn host(&self) -> HostFacts {
        unimplemented!()
    }

    fn paths(&self) -> DefaultPaths {
        unimplemented!()
    }

    fn detect_sources(&self, _: &HostFacts, _: &CollectionSection) -> Vec<Detected> {
        Vec::new()
    }

    fn build_source(
        &self,
        section: &SourceSection,
        _: &Host,
        _: &AgentInfo,
        _: &NoiseFilter,
    ) -> Result<Arc<dyn Source>, BuildError> {
        Err(UnsupportedSource::new(section).into())
    }

    fn read_host(&self, _: Extras) -> HostReading {
        HostReading {
            booted: Some(
                self.booted + Duration::from_secs(self.hosts.fetch_add(1, Ordering::SeqCst)),
            ),
            ..HostReading::default()
        }
    }

    fn read_disks(&self) -> (Vec<Disk>, Vec<String>) {
        let work = |bytes| DiskWork {
            bytes,
            ..DiskWork::default()
        };
        let disk = Disk {
            name: "sda".into(),
            read: work(512 * (1 + self.disks.fetch_add(1, Ordering::SeqCst))),
            written: work(1024),
            ..Disk::default()
        };
        (vec![disk], Vec::new())
    }

    fn mounts(&self) -> Vec<Mount> {
        vec![Mount {
            id: "8:1".into(),
            device: "/dev/sda1".into(),
            mountpoint: "/".into(),
            path: "/".into(),
            fs_type: "ext4".into(),
            read_only: false,
        }]
    }

    fn space(&self, _: &std::path::Path) -> std::io::Result<Space> {
        Ok(Space::of_blocks(4096, (10, 4, 4), (0, 0)))
    }
}

/// The host's series go on over a reload from the start they had, and a source's queue depth goes
/// with the source. Each round waits for an export, which is ten seconds away at most.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_keeps_the_hosts_counts_and_ends_the_depth_of_a_source_it_removes() {
    let began = SystemTime::now();
    let (url, seen) = collector(OtlpProtocol::Grpc).await;
    let connection = connect(&otlp_config(url, OtlpProtocol::Grpc), &host(), &agent()).unwrap();
    let config = MetricsSection {
        interval_secs: 10,
        ..MetricsSection::default()
    };
    let mut export = Export::default();
    let booted = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    // The sources with a depth in the first export that has `source`.
    let depths = |source: &str| -> Vec<String> {
        let of = |taken: &Taken| -> Vec<String> {
            let metrics = (taken.request.resource_metrics.iter())
                .flat_map(|r| &r.scope_metrics)
                .flat_map(|s| &s.metrics);
            let Some(metric) = metrics
                .into_iter()
                .find(|m| m.name == "agent_source_queue_depth")
            else {
                return Vec::new();
            };
            let Some(metric::Data::Gauge(gauge)) = &metric.data else {
                panic!("{metric:?}")
            };
            assert_eq!(metric.unit, "{record}");
            let points = gauge.data_points.iter();
            // What was read isn't what waits.
            let none = Some(number_data_point::Value::AsInt(0));
            assert!(points.clone().all(|p| p.value == none), "{metric:?}");
            points
                .filter_map(|p| text(&p.attributes, "source"))
                .collect()
        };
        let all = seen.metrics();
        let first = (all.iter().map(of)).find(|has| has.iter().any(|one| one == source));
        first.unwrap_or_default()
    };
    let stats = Arc::new(PipelineStats::default());
    // Every count of bytes read that went out, over the reload too.
    let mut reads: Vec<i64> = Vec::new();
    let mut asked = 0;
    let mut disks: Vec<(Arc<OneDisk>, u64)> = Vec::new();
    for source in ["logs", "web"] {
        seen.clear();
        // A host of each run's own, so a pass the last run left going shows.
        let disk = Arc::new(OneDisk {
            booted: booted + Duration::from_secs(asked),
            hosts: AtomicU64::new(0),
            disks: AtomicU64::new(asked),
        });
        let one_disk: Arc<dyn Platform> = Arc::clone(&disk) as Arc<dyn Platform>;
        let read_before = 512 * i64::try_from(asked).unwrap();
        let run = Run {
            config: &config,
            transport: "otlp",
            otlp: Some(&connection),
            destination: None,
            cert: None,
            platform: Some(&one_disk),
            services: None,
        };
        let stop = CancellationToken::new();
        let sampling = export.run(&run, &stats, stop.clone()).await.unwrap();
        stats.sources.source(source).note_read();
        // An export the last round left on its way has no more bytes than that round's.
        let is_new = || disk_of(&seen).is_some_and(|(bytes, ..)| bytes[0] > read_before);
        let is_sent = || !depths(source).is_empty() && is_new();
        assert!(
            eventually(Duration::from_secs(40), is_sent).await,
            "{source}: {:?} {:?}",
            depths(source),
            disk_of(&seen)
        );
        stop.cancel();
        sampling.await.unwrap();
        // A stop waits on no read, and one that is out holds the host until it returns.
        let is_let_go = || Arc::strong_count(&disk) == 2;
        assert!(
            eventually(Duration::from_secs(10), is_let_go).await,
            "{source}: the host is still held"
        );
        assert_eq!(depths(source), [source], "a source that is gone has none");
        let (bytes, start, read) = disk_of(&seen).unwrap();
        assert_eq!((bytes.len(), bytes[1]), (2, 1024));
        asked = disk.disks.load(Ordering::SeqCst);
        disks.push((disk, asked));
        for taken in seen.metrics() {
            let one = Seen::default();
            one.note_metrics(taken.request, None);
            reads.extend(disk_of(&one).map(|(bytes, ..)| bytes[0]));
        }
        // The boot as the first read had it, and never a later read's or the agent's start.
        assert_eq!(start, booted);
        assert!((began..=SystemTime::now()).contains(&read), "{read:?}");
    }
    let most = 512 * i64::try_from(asked).unwrap();
    let is_real = |bytes: &i64| (512..=most).contains(bytes) && bytes % 512 == 0;
    assert!(
        reads.is_sorted() && reads.iter().all(is_real),
        "{reads:?} of {most}"
    );
    let (first, then) = &disks[0];
    assert_eq!(
        first.disks.load(Ordering::SeqCst),
        *then,
        "the first run's host is still read"
    );
    let usage = metric_named(&seen, "system.filesystem.usage").expect("a filesystem");
    let used = sum_of(&usage, ("system.filesystem.state", "used"));
    assert_eq!((used, usage.unit.as_str()), (Some(6 * 4096), "By"));
    let sent = seen.metrics();
    let of_host = |taken: &&Taken| format!("{:?}", taken.request).contains("system.disk.io");
    let of_host = &sent.iter().find(of_host).unwrap().request.resource_metrics[0];
    let resource = &of_host.resource.as_ref().unwrap().attributes;
    let environment = scalo::env::get_app_env();
    for (name, value) in [
        ("service.name", "hyperi-agent"),
        ("host.name", "test-host"),
        ("deployment.environment.name", environment.as_str()),
        ("host.arch", std::env::consts::ARCH),
    ] {
        assert_eq!(text(resource, name).as_deref(), Some(value), "{name}");
    }

    stats.sources.source("last").note_read();
    export.finish(&stats).await;
    let has_last = || !depths("last").is_empty();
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
        interval_secs: 10,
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
    #[allow(clippy::cast_precision_loss, reason = "a date in seconds")]
    let ends = cert.window().unwrap().not_after.unix_timestamp() as f64;

    let mut export = Export::default();
    for (transport, cert, delivered) in [("http", Some(&cert), 3), ("otlp", None, 2)] {
        let run = Run {
            config: &config,
            transport,
            otlp: Some(&connection),
            destination: None,
            cert,
            platform: None,
            services: None,
        };
        let stop = CancellationToken::new();
        let sampling = export.run(&run, &stats, stop.clone()).await.unwrap();
        stats.record_delivery(delivered);
        if cert.is_some() {
            // The certificate's end is sent, so its going is one.
            let is_sent = || expiry(&seen) == Some(ends);
            assert!(eventually(Duration::from_secs(40), is_sent).await);
        }
        stop.cancel();
        sampling.await.unwrap();
    }
    seen.clear();
    export.finish(&stats).await;
    assert!(eventually(crate::common::WAIT, || !seen.metrics().is_empty()).await);
    let delivered = metric_named(&seen, "records_delivered_total").expect("records delivered");
    assert_eq!(sum_of(&delivered, ("transport", "http")), Some(3));
    assert_eq!(sum_of(&delivered, ("transport", "otlp")), Some(2));
    let is_over = || expiry(&seen) == Some(0.0);
    assert!(
        eventually(crate::common::WAIT, is_over).await,
        "{:?}",
        expiry(&seen)
    );
}

/// The first client certificate's end in the last export that has it.
fn expiry(seen: &Seen) -> Option<f64> {
    gauge_of(&metric_named(
        seen,
        "agent_tls_client_cert_expiry_timestamp_seconds",
    )?)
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
