// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/otlp_sink.rs
// Purpose:   The OTLP sink against a local collector over gRPC and HTTP, alone and in the pipeline
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use agent_core::http_sink::{ProxySetting, TlsSettings};
use agent_core::otlp_sink::{OtlpProtocol, OtlpSink, OtlpSinkConfig, StoredCount};
use agent_core::pipeline::PipelineConfig;
use agent_core::record::{Labels, Record, Sequence, SourceInfo};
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
    ExportLogsPartialSuccess, ExportLogsServiceRequest, ExportLogsServiceResponse,
};
use opentelemetry_proto::tonic::common::v1::any_value::Value;
use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue};
use opentelemetry_proto::tonic::logs::v1::LogRecord;
use prost::Message as _;
use tokio::time::Instant;

use crate::common::{
    Fixture, WAIT, agent, append, closed_port, eventually, host, lines, pipeline_config,
    whole_lines,
};

/// What the collector answers an export with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Accept,
    /// Accepted, naming this many records more than came as stored.
    Counted(i64),
    /// Accepted, with this many records refused.
    Partial(i64),
    /// Unavailable on gRPC, 503 with `Retry-After: 1` on HTTP.
    Busy,
    /// Unauthenticated on gRPC, 401 on HTTP.
    Unauthorized,
    /// Invalid argument on gRPC, 400 on HTTP.
    Bad,
}

pub type Rule = Arc<dyn Fn(&ExportLogsServiceRequest) -> Answer + Send + Sync>;

/// One export the collector saw, and whether it answered that it took every record.
#[derive(Clone)]
pub struct Seen {
    request: ExportLogsServiceRequest,
    tenant: Option<String>,
    gzip: bool,
    taken: bool,
}

pub type Log = Arc<Mutex<Vec<Seen>>>;

pub struct Collector {
    pub url: String,
    log: Log,
}

impl Collector {
    pub async fn start(protocol: OtlpProtocol, rule: Rule) -> Self {
        let log = Log::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        match protocol {
            OtlpProtocol::Grpc => {
                let service = LogsServiceServer::new(Grpc {
                    rule,
                    log: Arc::clone(&log),
                })
                .accept_compressed(tonic::codec::CompressionEncoding::Gzip);
                tokio::spawn(
                    tonic::transport::Server::builder()
                        .add_service(service)
                        .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener)),
                );
            }
            OtlpProtocol::Http => {
                let app = Router::new()
                    .route("/v1/logs", post(http_export))
                    .with_state((rule, Arc::clone(&log)));
                tokio::spawn(async move { axum::serve(listener, app).await });
            }
        }
        Self { url, log }
    }

    fn seen(&self) -> Vec<Seen> {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The file records' messages in the exports the collector took, in order.
    pub fn taken_messages(&self) -> Vec<String> {
        self.seen()
            .iter()
            .filter(|s| s.taken)
            .flat_map(|s| file_messages(&s.request))
            .collect()
    }
}

fn note(log: &Log, request: ExportLogsServiceRequest, tenant: Option<String>, gzip: bool) -> usize {
    let mut log = log.lock().unwrap_or_else(PoisonError::into_inner);
    log.push(Seen {
        request,
        tenant,
        gzip,
        taken: false,
    });
    log.len() - 1
}

fn mark_taken(log: &Log, index: usize) {
    log.lock().unwrap_or_else(PoisonError::into_inner)[index].taken = true;
}

fn partial(rejected: i64) -> ExportLogsServiceResponse {
    ExportLogsServiceResponse {
        partial_success: Some(ExportLogsPartialSuccess {
            rejected_log_records: rejected,
            error_message: "some records were bad".into(),
        }),
    }
}

/// The answer's header that says how many records are stored.
const STORED: &str = "x-stored";

/// The request's header that says how many it has.
const SENT: &str = "x-sent";

fn claimed(header: Option<&[u8]>) -> Option<i64> {
    std::str::from_utf8(header?).ok()?.parse().ok()
}

struct Grpc {
    rule: Rule,
    log: Log,
}

#[tonic::async_trait]
impl LogsService for Grpc {
    async fn export(
        &self,
        request: tonic::Request<ExportLogsServiceRequest>,
    ) -> Result<tonic::Response<ExportLogsServiceResponse>, tonic::Status> {
        let tenant = request
            .metadata()
            .get("x-tenant")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let gzip = request
            .metadata()
            .get("grpc-encoding")
            .is_some_and(|v| v.to_str().ok() == Some("gzip"));
        let claimed = claimed(
            request
                .metadata()
                .get(SENT)
                .map(tonic::metadata::MetadataValue::as_bytes),
        );
        let request = request.into_inner();
        assert_count(claimed, &request);
        let answer = (self.rule)(&request);
        let sent = claimed.unwrap_or(-1);
        let index = note(&self.log, request, tenant, gzip);
        match answer {
            Answer::Counted(more) => {
                mark_taken(&self.log, index);
                let mut answer = tonic::Response::new(ExportLogsServiceResponse::default());
                let count = (sent + more).to_string().parse().unwrap();
                answer.metadata_mut().insert(STORED, count);
                Ok(answer)
            }
            Answer::Accept => {
                mark_taken(&self.log, index);
                Ok(tonic::Response::new(ExportLogsServiceResponse::default()))
            }
            Answer::Partial(rejected) => Ok(tonic::Response::new(partial(rejected))),
            Answer::Busy => Err(tonic::Status::unavailable("busy")),
            Answer::Unauthorized => Err(tonic::Status::unauthenticated("no")),
            Answer::Bad => Err(tonic::Status::invalid_argument("bad")),
        }
    }
}

async fn http_export(
    State((rule, log)): State<(Rule, Log)>,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    let gzip = headers
        .get(header::CONTENT_ENCODING)
        .is_some_and(|v| v == "gzip");
    let plain = if gzip {
        let mut plain = Vec::new();
        std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&body[..]), &mut plain)
            .unwrap();
        plain
    } else {
        body.to_vec()
    };
    let request = ExportLogsServiceRequest::decode(&plain[..]).unwrap();
    let tenant = headers
        .get("x-tenant")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let answer = rule(&request);
    let claimed = claimed(headers.get(SENT).map(axum::http::HeaderValue::as_bytes));
    assert_count(claimed, &request);
    let sent = claimed.unwrap_or(-1);
    let index = note(&log, request, tenant, gzip);
    let protobuf = [(header::CONTENT_TYPE, "application/x-protobuf")];
    match answer {
        Answer::Accept => {
            mark_taken(&log, index);
            (StatusCode::OK, protobuf, Vec::new()).into_response()
        }
        Answer::Counted(more) => {
            mark_taken(&log, index);
            let count = [(STORED, (sent + more).to_string())];
            (StatusCode::OK, protobuf, count, Vec::new()).into_response()
        }
        Answer::Partial(rejected) => {
            (StatusCode::OK, protobuf, partial(rejected).encode_to_vec()).into_response()
        }
        Answer::Busy => (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "1")],
        )
            .into_response(),
        Answer::Unauthorized => StatusCode::UNAUTHORIZED.into_response(),
        Answer::Bad => StatusCode::BAD_REQUEST.into_response(),
    }
}

fn text(value: &AnyValue) -> &str {
    match value.value.as_ref() {
        Some(Value::StringValue(text)) => text,
        other => panic!("not a string: {other:?}"),
    }
}

/// A count the sender claims is of the records it sent.
fn assert_count(claimed: Option<i64>, request: &ExportLogsServiceRequest) {
    let sent = i64::try_from(logs(request).len()).unwrap();
    assert!(claimed.is_none_or(|n| n == sent), "{claimed:?} of {sent}");
}

fn attribute<'a>(attributes: &'a [KeyValue], name: &str) -> Option<&'a str> {
    attributes
        .iter()
        .find(|kv| kv.key == name)
        .and_then(|kv| kv.value.as_ref())
        .map(text)
}

fn logs(request: &ExportLogsServiceRequest) -> Vec<&LogRecord> {
    request
        .resource_logs
        .iter()
        .flat_map(|r| &r.scope_logs)
        .flat_map(|s| &s.log_records)
        .collect()
}

fn body(log: &LogRecord) -> &str {
    text(log.body.as_ref().unwrap())
}

/// The messages of the file records in `request`.
fn file_messages(request: &ExportLogsServiceRequest) -> Vec<String> {
    logs(request)
        .into_iter()
        .filter(|l| attribute(&l.attributes, "hyperi.source.type") == Some("file"))
        .map(|l| body(l).to_owned())
        .collect()
}

fn config(url: &str, protocol: OtlpProtocol) -> OtlpSinkConfig {
    OtlpSinkConfig {
        endpoint: url.into(),
        protocol,
        headers: vec![("x-tenant".into(), "blue".into())],
        header_files: BTreeMap::new(),
        stored_count: None,
        gzip: true,
        timeout: Duration::from_secs(5),
        tls: TlsSettings::default(),
        proxy: ProxySetting::None,
    }
}

fn sink(url: &str, protocol: OtlpProtocol) -> OtlpSink {
    OtlpSink::new(&config(url, protocol), &host(), &agent()).unwrap()
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

const PROTOCOLS: [OtlpProtocol; 2] = [OtlpProtocol::Grpc, OtlpProtocol::Http];

fn accept_all() -> Rule {
    Arc::new(|_| Answer::Accept)
}

fn record(i: usize) -> Record {
    Record {
        id: format!("id{i}"),
        time: Some(
            time::OffsetDateTime::from_unix_timestamp(1_700_000_000 + i64::try_from(i).unwrap())
                .unwrap(),
        ),
        collected: time::OffsetDateTime::UNIX_EPOCH,
        stamp: agent_core::record::Interned::new(agent_core::record::Stamp {
            host: host(),
            agent: agent(),
            source: SourceInfo {
                kind: "file".into(),
                name: "logs".into(),
            },
        }),
        threat: None,
        labels: agent_core::record::Interned::new(Labels {
            tags: vec!["site-a".into()],
            fields: BTreeMap::from([("team".to_owned(), serde_json::json!("soc"))]),
        }),
        tags: agent_core::tags::Tags::default(),
        sequence: Some(Sequence {
            stream: "file:logs".into(),
            seq: u64::try_from(i).unwrap() + 1,
        }),
        event: serde_json::json!({
            "message": format!("line {i}"),
            "level": if i == 0 { "error" } else { "info" },
            "path": "/var/log/app.log",
        }),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_arrives_as_one_export_with_body_severity_attributes_and_resource() {
    for protocol in PROTOCOLS {
        let collector = Collector::start(protocol, accept_all()).await;
        let batch: Vec<Record> = (0..3).map(record).collect();
        let answer = sink(&collector.url, protocol).deliver(&batch, soon()).await;
        assert_eq!(answer, Delivery::Delivered, "{protocol:?}");

        let seen = collector.seen();
        assert_eq!(seen.len(), 1, "{protocol:?}: one export per batch");
        assert_eq!(seen[0].tenant.as_deref(), Some("blue"), "{protocol:?}");
        assert!(seen[0].gzip, "{protocol:?}: compressed");

        let resource = seen[0].request.resource_logs[0].resource.as_ref().unwrap();
        // OpenTelemetry names macOS `darwin`, where Rust says `macos`.
        let os_type = if cfg!(target_os = "macos") {
            "darwin"
        } else {
            std::env::consts::OS
        };
        for (name, want) in [
            ("service.name", "hyperi-agent"),
            ("service.version", agent_core::VERSION),
            ("service.instance.id", "test"),
            ("host.name", "test-host"),
            ("os.type", os_type),
        ] {
            assert_eq!(
                attribute(&resource.attributes, name),
                Some(want),
                "{protocol:?}: {name}"
            );
        }

        let sent = logs(&seen[0].request);
        assert_eq!(sent.len(), 3, "{protocol:?}");
        let first = sent[0];
        assert_eq!(body(first), "line 0", "{protocol:?}");
        assert_eq!(
            (first.severity_number, first.severity_text.as_str()),
            (17, "error"),
            "{protocol:?}"
        );
        assert_eq!(
            first.time_unix_nano, 1_700_000_000_000_000_000,
            "{protocol:?}"
        );
        assert_eq!(sent[1].severity_number, 9, "{protocol:?}: info");
        for (name, want) in [
            ("log.record.uid", "id0"),
            ("hyperi.source.type", "file"),
            ("hyperi.source.name", "logs"),
            ("hyperi.stream", "file:logs"),
            ("hyperi.seq", "1"),
            ("hyperi.tags", "site-a"),
            ("fields.team", "soc"),
            ("event.path", "/var/log/app.log"),
        ] {
            assert_eq!(
                attribute(&first.attributes, name),
                Some(want),
                "{protocol:?}: {name}"
            );
        }
        assert_eq!(
            attribute(&first.attributes, "host.name"),
            None,
            "{protocol:?}: the agent's own host is on the resource alone"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_answer_is_delivered_retried_held_or_rejected() {
    let cases = [
        (Answer::Accept, "delivered"),
        (Answer::Busy, "retry"),
        (Answer::Unauthorized, "hold"),
        (Answer::Bad, "reject"),
        (Answer::Partial(1), "reject"),
    ];
    for protocol in PROTOCOLS {
        for (answer, wanted) in cases {
            let collector = Collector::start(protocol, Arc::new(move |_| answer)).await;
            let batch: Vec<Record> = (0..2).map(record).collect();
            let got = sink(&collector.url, protocol).deliver(&batch, soon()).await;
            let kind = match &got {
                Delivery::Delivered => "delivered",
                Delivery::Retry { after, .. } => {
                    let wait = (protocol == OtlpProtocol::Http && answer == Answer::Busy)
                        .then_some(Duration::from_secs(1));
                    assert_eq!(*after, wait, "{protocol:?} {answer:?}");
                    "retry"
                }
                Delivery::Hold { .. } => "hold",
                Delivery::Unconfirmed { .. } => "unconfirmed",
                Delivery::Reject { .. } => "reject",
            };
            assert_eq!(kind, wanted, "{protocol:?} {answer:?}: {got:?}");
            assert_eq!(
                collector.taken_messages().len(),
                if answer == Answer::Accept { 2 } else { 0 },
                "{protocol:?} {answer:?}"
            );
        }

        let (_closed, address) = closed_port();
        let closed = format!("http://{address}");
        let batch = [record(0)];
        let got = sink(&closed, protocol).deliver(&batch, soon()).await;
        assert!(
            matches!(got, Delivery::Retry { .. }),
            "{protocol:?}: a closed port: {got:?}"
        );
    }
}

/// With the two headers named, a success that doesn't say every record is stored is no delivery.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_counted_answer_is_the_only_delivery_where_the_config_asks_for_one() {
    for protocol in PROTOCOLS {
        for (answer, wanted) in [
            (Answer::Counted(0), None),
            (Answer::Counted(-1), Some("without confirming")),
            (Answer::Counted(1), Some("without confirming")),
            (Answer::Accept, Some("without confirming")),
            (Answer::Bad, Some("refused the records")),
            (Answer::Unauthorized, Some("turned the credential")),
        ] {
            let collector = Collector::start(protocol, Arc::new(move |_| answer)).await;
            let config = OtlpSinkConfig {
                stored_count: Some(StoredCount::new(SENT, STORED)),
                ..config(&collector.url, protocol)
            };
            let sink = OtlpSink::new(&config, &host(), &agent()).unwrap();
            let batch: Vec<Record> = (0..2).map(record).collect();
            let case = format!("{protocol:?} {answer:?}");
            match (sink.deliver(&batch, soon()).await, wanted) {
                (Delivery::Delivered, None) => {}
                (Delivery::Retry { reason, .. }, Some(why)) => {
                    assert!(reason.contains(why), "{case}: {reason}");
                }
                (got, _) => panic!("{case}: {got:?}"),
            }
        }
    }
}

/// Whether the collector turns the next request's credential down.
#[cfg(unix)]
type TurnDown = Arc<AtomicBool>;

/// A collector that turns a credential down when it is told to.
#[cfg(unix)]
async fn choosy(protocol: OtlpProtocol) -> (Collector, TurnDown) {
    let turned_down = TurnDown::default();
    let no = Arc::clone(&turned_down);
    let rule = move |_: &ExportLogsServiceRequest| {
        if no.swap(false, Ordering::SeqCst) {
            Answer::Unauthorized
        } else {
            Answer::Accept
        }
    };
    let collector = Collector::start(protocol, Arc::new(rule)).await;
    (collector, turned_down)
}

/// The settings for `collector` with its tenant read from `token`.
#[cfg(unix)]
fn with_token(collector: &Collector, protocol: OtlpProtocol, token: &Path) -> OtlpSinkConfig {
    let file = agent_core::otlp_sink::HeaderFile {
        path: token.to_owned(),
        prefix: "Bearer ".into(),
    };
    OtlpSinkConfig {
        headers: Vec::new(),
        header_files: BTreeMap::from([("x-tenant".to_owned(), file)]),
        ..config(&collector.url, protocol)
    }
}

/// The tenants `collector` saw, each once however often it came in a row.
#[cfg(unix)]
fn tenants(collector: &Collector) -> Vec<String> {
    let mut seen: Vec<_> = (collector.seen().into_iter())
        .filter_map(|s| s.tenant)
        .collect();
    seen.dedup();
    seen
}

/// A secret store writes a new token over the old one, which the collector then turns down.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_header_from_a_file_follows_the_file() {
    for protocol in PROTOCOLS {
        let dir = tempfile::tempdir().unwrap();
        let path = write_private(dir.path(), "token", "old\n");
        let (collector, turned_down) = choosy(protocol).await;
        let config = with_token(&collector, protocol, &path);
        let open = std::os::unix::fs::PermissionsExt::from_mode;
        std::fs::set_permissions(&path, open(0o644)).unwrap();
        let Err(refused) = OtlpSink::new(&config, &host(), &agent()) else {
            panic!("a token anyone can read was used");
        };
        assert!(refused.to_string().contains("x-tenant"), "{refused}");
        std::fs::set_permissions(&path, open(0o600)).unwrap();
        let sink = OtlpSink::new(&config, &host(), &agent()).unwrap();
        let batch = [record(0)];
        let first = sink.deliver(&batch, soon()).await;
        assert_eq!(first, Delivery::Delivered, "{protocol:?}");

        for (text, mode, is_tried) in [
            ("new\n", 0o600, true),
            ("new\n", 0o644, false),
            ("open\n", 0o644, false),
            ("\u{feff}marked\r\n", 0o600, true),
        ] {
            write_private(dir.path(), "token", text);
            std::fs::set_permissions(&path, open(mode)).unwrap();
            turned_down.store(true, Ordering::SeqCst);
            let refused = sink.deliver(&batch, soon()).await;
            assert_eq!(
                matches!(refused, Delivery::Retry { .. }),
                is_tried,
                "{protocol:?} {text:?}: a renewed token is tried before the batch is held: {refused:?}"
            );
            let again = sink.deliver(&batch, soon()).await;
            assert_eq!(again, Delivery::Delivered, "{protocol:?} {text:?}");
        }
        assert_eq!(
            tenants(&collector),
            ["Bearer old", "Bearer new", "Bearer marked"],
            "{protocol:?}: one anyone can read is never sent"
        );
    }
}

/// The agent's own metrics keep the connection they started with, and the token file can hold the
/// credential of the collector a reload moved to.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_metrics_have_left_never_reads_the_next_collectors_token() {
    use agent_core::config::{HostMetricsSection, MetricsSection};
    use agent_core::metrics::{Export, Run};
    use agent_core::pipeline::PipelineStats;
    use tokio_util::sync::CancellationToken;

    let protocol = OtlpProtocol::Http;
    let dir = tempfile::tempdir().unwrap();
    let path = write_private(dir.path(), "token", "first\n");
    let (collector, turned_down) = choosy(protocol).await;
    let (other, _) = choosy(protocol).await;
    let sink_to = |collector: &Collector| {
        let config = with_token(collector, protocol, &path);
        OtlpSink::new(&config, &host(), &agent()).unwrap()
    };
    let first = sink_to(&collector);
    let metrics = MetricsSection {
        host: HostMetricsSection {
            enabled: false,
            ..HostMetricsSection::default()
        },
        ..MetricsSection::default()
    };
    let stats = Arc::new(PipelineStats::default());
    let mut export = Export::default();
    for (current, token) in [
        (Some(&first), "second"),
        (Some(&sink_to(&collector)), "third"),
        (Some(&sink_to(&other)), "for-the-other"),
        (Some(&sink_to(&collector)), "fourth"),
        (None, "for-what-came-after"),
    ] {
        let stop = CancellationToken::new();
        let connection = current.and_then(OtlpSink::otlp_connection);
        let run = Run {
            config: &metrics,
            transport: "otlp",
            otlp: connection.as_ref(),
            destination: None,
            cert: None,
            platform: None,
            services: None,
        };
        let sampling = export.run(&run, &stats, stop.clone()).await;
        write_private(dir.path(), "token", token);
        turned_down.store(true, Ordering::SeqCst);
        first.deliver(&[record(0)], soon()).await;
        let answer = first.deliver(&[record(0)], soon()).await;
        assert_eq!(answer, Delivery::Delivered, "{token}");
        stop.cancel();
        if let Some(sampling) = sampling {
            sampling.await.unwrap();
        }
    }
    assert_eq!(
        tenants(&collector),
        ["first", "second", "third", "fourth"].map(|token| format!("Bearer {token}"))
    );
}

fn otlp_pipeline_config() -> PipelineConfig {
    PipelineConfig {
        attempt_timeout: Duration::from_millis(1500),
        probe_after_rejects: 50,
        ..pipeline_config()
    }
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
async fn a_cursor_moves_only_after_the_collector_takes_the_records() {
    for protocol in PROTOCOLS {
        let fixture = Fixture::new();
        let up = Arc::new(AtomicBool::new(false));
        let gate = Arc::clone(&up);
        let collector = Collector::start(
            protocol,
            Arc::new(move |request| {
                if gate.load(Ordering::SeqCst) || file_messages(request).is_empty() {
                    Answer::Accept
                } else {
                    Answer::Busy
                }
            }),
        )
        .await;
        append(&fixture.log("app.log"), &lines("x", 0..20));
        let running = fixture.start_with(
            fixture.tail_config("*.log"),
            Arc::new(sink(&collector.url, protocol)),
            otlp_pipeline_config(),
        );

        assert!(
            eventually(WAIT, || {
                let seen = collector.seen();
                seen.iter().any(|s| !file_messages(&s.request).is_empty())
            })
            .await,
            "{protocol:?}: no batch of lines was sent"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(collector.taken_messages().is_empty(), "{protocol:?}");
        assert!(
            fixture.stored_offsets().iter().all(|offset| *offset == 0),
            "{protocol:?}: a cursor moved while the collector was refusing: {:?}",
            fixture.stored_offsets()
        );

        up.store(true, Ordering::SeqCst);
        let arrived = eventually(WAIT, || collector.taken_messages().len() >= 20).await;
        // Each request as its file record count, `+` when taken, to tell no send from a refusal.
        let requests: Vec<String> = collector
            .seen()
            .iter()
            .map(|s| {
                format!(
                    "{}{}",
                    file_messages(&s.request).len(),
                    if s.taken { "+" } else { "-" }
                )
            })
            .collect();
        assert!(
            arrived,
            "{protocol:?}: the records did not arrive once the collector took them; requests: {}",
            requests.join(" ")
        );
        running.stop().await;
        assert_eq!(
            collector.taken_messages(),
            lines("x", 0..20),
            "{protocol:?}"
        );
        let end =
            u64::try_from(lines("x", 0..20).iter().map(|l| l.len() + 1).sum::<usize>()).unwrap();
        assert_eq!(fixture.stored_offsets(), vec![end], "{protocol:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_record_is_narrowed_out_and_goes_to_the_reject_file() {
    for protocol in PROTOCOLS {
        for partial_success in [false, true] {
            let fixture = Fixture::new();
            let collector = Collector::start(
                protocol,
                Arc::new(move |request| {
                    let bad = file_messages(request)
                        .iter()
                        .filter(|m| m.starts_with("bad"))
                        .count();
                    match (bad, partial_success) {
                        (0, _) => Answer::Accept,
                        (n, true) => Answer::Partial(i64::try_from(n).unwrap()),
                        (_, false) => Answer::Bad,
                    }
                }),
            )
            .await;
            let mut written = lines("good", 0..30);
            written.insert(4, "bad-a".into());
            written.insert(19, "bad-b".into());
            append(&fixture.log("app.log"), &written);
            let running = fixture.start_with(
                fixture.tail_config("*.log"),
                Arc::new(sink(&collector.url, protocol)),
                otlp_pipeline_config(),
            );

            assert!(
                eventually(WAIT, || collector.taken_messages().len() >= 30
                    && rejected(&fixture).len() >= 2)
                .await,
                "{protocol:?} partial={partial_success}: taken {}, rejected {:?}",
                collector.taken_messages().len(),
                rejected(&fixture)
            );
            running.stop().await;
            assert_eq!(
                collector.taken_messages(),
                lines("good", 0..30),
                "{protocol:?} partial={partial_success}"
            );
            assert_eq!(
                rejected(&fixture),
                vec!["bad-a", "bad-b"],
                "{protocol:?} partial={partial_success}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forwarded_record_names_its_own_host() {
    let collector = Collector::start(OtlpProtocol::Grpc, accept_all()).await;
    let mut forwarded = record(0);
    forwarded.stamp = forwarded.stamp.with(|s| {
        s.host.name = "dc1".into();
        s.host.via = Some("wec1".into());
    });
    let answer = sink(&collector.url, OtlpProtocol::Grpc)
        .deliver(&[forwarded], soon())
        .await;
    assert_eq!(answer, Delivery::Delivered);
    let seen = collector.seen();
    let sent = logs(&seen[0].request);
    assert_eq!(attribute(&sent[0].attributes, "host.name"), Some("dc1"));
    assert_eq!(
        attribute(&sent[0].attributes, "hyperi.host.via"),
        Some("wec1")
    );
}

/// Connections over TLS, one that fails its handshake left out.
struct TlsListener(tokio::net::TcpListener, tokio_rustls::TlsAcceptor);

impl axum::serve::Listener for TlsListener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, address) = self.0.accept().await.unwrap();
            if let Ok(stream) = self.1.accept(stream).await {
                return (stream, address);
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.0.local_addr()
    }
}

/// `listener` over TLS with the certificate `issued`, asking for the client certificate `client`.
fn over_tls(
    listener: tokio::net::TcpListener,
    issued: &rcgen::CertifiedKey<rcgen::KeyPair>,
    client: &rcgen::Certificate,
) -> TlsListener {
    use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio_rustls::rustls::server::WebPkiClientVerifier;
    use tokio_rustls::rustls::{RootCertStore, ServerConfig, crypto::aws_lc_rs};

    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(client.der().clone()).unwrap();
    let clients =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider));
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der()));
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(clients.build().unwrap())
        .with_single_cert(vec![issued.cert.der().clone()], key)
        .unwrap();
    TlsListener(listener, tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

/// A collector over TLS for `localhost`, asking for the client certificate `client`, and its own
/// certificate as PEM.
async fn tls_collector(
    protocol: OtlpProtocol,
    client: &rcgen::Certificate,
) -> (String, Log, String) {
    use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};

    let issued = crate::common::self_signed(vec!["localhost".to_owned()]);
    let cert_pem = issued.cert.pem();
    let log = Log::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    if protocol == OtlpProtocol::Http {
        let app = Router::new()
            .route("/v1/logs", post(http_export))
            .with_state((accept_all(), Arc::clone(&log)));
        let listener = over_tls(listener, &issued, client);
        tokio::spawn(async move { axum::serve(listener, app).await });
        return (url, log, cert_pem);
    }
    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(
            &cert_pem,
            issued.signing_key.serialize_pem(),
        ))
        .client_ca_root(Certificate::from_pem(client.pem()));
    let service = LogsServiceServer::new(Grpc {
        rule: accept_all(),
        log: Arc::clone(&log),
    })
    .accept_compressed(tonic::codec::CompressionEncoding::Gzip);
    tokio::spawn(
        Server::builder()
            .tls_config(tls)
            .unwrap()
            .add_service(service)
            .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener)),
    );
    (url, log, cert_pem)
}

fn write_private(dir: &Path, name: &str, text: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    path
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_collector_over_tls_is_trusted_by_its_ca_file_and_asked_for_the_client_identity() {
    let client = crate::common::self_signed(vec!["client".to_owned()]);
    let other = crate::common::self_signed(vec!["localhost".to_owned()]);
    let dir = tempfile::tempdir().unwrap();
    let identity = write_private(
        dir.path(),
        "client.pem",
        &format!(
            "{}{}",
            client.cert.pem(),
            client.signing_key.serialize_pem()
        ),
    );
    let wrong_ca = write_private(dir.path(), "wrong.pem", &other.cert.pem());
    for protocol in PROTOCOLS {
        let (url, log, ca_pem) = tls_collector(protocol, &client.cert).await;
        let ca = write_private(dir.path(), "ca.pem", &ca_pem);
        let sink_with = |tls: TlsSettings| {
            let mut c = config(&url, protocol);
            c.tls = tls;
            OtlpSink::new(&c, &host(), &agent()).unwrap()
        };
        let trusting = TlsSettings {
            // The one that vouches for the collector is the second.
            extra_ca: vec![wrong_ca.clone(), ca],
            exclusive: true,
            client_identity: Some(identity.clone()),
            ..TlsSettings::default()
        };
        let answer = sink_with(trusting.clone())
            .deliver(&[record(0)], soon())
            .await;
        assert_eq!(answer, Delivery::Delivered, "{protocol:?}");
        assert_eq!(log.lock().unwrap().len(), 1, "{protocol:?}");

        let anonymous = TlsSettings {
            client_identity: None,
            ..trusting.clone()
        };
        let answer = sink_with(anonymous).deliver(&[record(0)], soon()).await;
        assert_ne!(answer, Delivery::Delivered, "{protocol:?}: no identity");

        let distrusting = TlsSettings {
            extra_ca: vec![wrong_ca.clone()],
            ..trusting
        };
        let answer = sink_with(distrusting).deliver(&[record(0)], soon()).await;
        assert!(
            matches!(answer, Delivery::Hold { .. }),
            "{protocol:?}: a certificate the CA file does not vouch for: {answer:?}"
        );
        assert_eq!(log.lock().unwrap().len(), 1, "{protocol:?}");
    }
}
