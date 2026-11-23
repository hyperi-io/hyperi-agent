// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/route.rs
// Purpose:   Location routes: proofs choose the route and its address, hold, and re-prove
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_core::config::{AgentConfig, SinkSection};
use agent_core::grpc_sink::GrpcSink;
use agent_core::http_sink::HttpSink;
use agent_core::record::{AgentInfo, Host, Labels, Record, SourceInfo};
use agent_core::route::{Gateway, Net, Proven, ResolveFuture, RoutedSink, RoutesSection, Timing};
use agent_core::sink::{Delivery, DeliveryFuture, Sink};
use agent_core::syslog_sink::SyslogSink;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::common::eventually;

/// DNS answers and a gateway the test sets. Loopback has one address, so a port stands in for
/// each host.
#[derive(Default)]
struct TestNet {
    answers: Mutex<HashMap<&'static str, SocketAddr>>,
    gateway: Mutex<Option<Gateway>>,
}

impl TestNet {
    fn answer(&self, name: &'static str, address: Option<SocketAddr>) {
        let mut answers = self.answers.lock().unwrap();
        match address {
            Some(address) => answers.insert(name, address),
            None => answers.remove(name),
        };
    }
}

impl Net for TestNet {
    fn gateway(&self) -> Option<Gateway> {
        *self.gateway.lock().unwrap()
    }

    /// The test fires the change signal itself.
    fn watch(&self, _changed: Arc<Notify>) -> Option<Box<dyn Send + Sync>> {
        Some(Box::new(()))
    }

    fn resolve<'a>(&'a self, host: &'a str, _port: u16) -> ResolveFuture<'a> {
        let answer = self.answers.lock().unwrap().get(host).copied();
        Box::pin(async move {
            answer
                .map(|a| vec![a])
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no {host}")))
        })
    }
}

/// A loopback listener that reads every connection, counting the bytes that arrive. Aborting
/// `task` closes the listener and every connection, and `open` falls to 0 once they are gone.
struct Server {
    address: SocketAddr,
    bytes: Arc<AtomicUsize>,
    open: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

struct Open(Arc<AtomicUsize>);

impl Drop for Open {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A [`Server`], reading through TLS when given an acceptor.
async fn serve(tls: Option<TlsAcceptor>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (bytes, open) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (count, live) = (Arc::clone(&bytes), Arc::clone(&open));
    let task = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        while let Ok((stream, _)) = listener.accept().await {
            let (tls, count) = (tls.clone(), Arc::clone(&count));
            live.fetch_add(1, Ordering::SeqCst);
            let open = Open(Arc::clone(&live));
            connections.spawn(async move {
                let _open = open;
                let mut reader: Box<dyn AsyncRead + Send + Unpin> = match tls {
                    None => Box::new(stream),
                    Some(tls) => match tls.accept(stream).await {
                        Ok(stream) => Box::new(stream),
                        Err(_) => return,
                    },
                };
                let mut buf = [0u8; 4096];
                while let Ok(n @ 1..) = reader.read(&mut buf).await {
                    count.fetch_add(n, Ordering::SeqCst);
                }
            });
        }
    });
    Server {
        address,
        bytes,
        open,
        task,
    }
}

/// A TLS [`Server`] with its own self-signed certificate for `name`, written to `<label>.pem` in
/// `dir`.
async fn tls_server(dir: &Path, label: &str, name: &str) -> Server {
    let issued = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
    std::fs::write(dir.join(format!("{label}.pem")), issued.cert.pem()).unwrap();
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der()));
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![issued.cert.der().clone()], key)
        .unwrap();
    serve(Some(TlsAcceptor::from(Arc::new(config)))).await
}

#[derive(Default)]
struct Recorder {
    batches: AtomicUsize,
}

impl Sink for Recorder {
    fn deliver<'a>(&'a self, _: &'a [Record], _: Instant) -> DeliveryFuture<'a> {
        self.batches.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Delivery::Delivered })
    }
}

/// Two TLS routes, `internal` then `external`, each pinned to its own collector's certificate.
struct Rig {
    _dir: tempfile::TempDir,
    net: Arc<TestNet>,
    sink: RoutedSink,
    internal: Arc<Recorder>,
    external: Arc<Recorder>,
    collectors: HashMap<&'static str, SocketAddr>,
}

impl Rig {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut collectors = HashMap::new();
        // The impostor answers for internal.test with a certificate nothing pinned vouches for.
        for (label, name) in [
            ("internal", "internal.test"),
            ("external", "external.test"),
            ("impostor", "internal.test"),
        ] {
            collectors.insert(label, tls_server(dir.path(), label, name).await.address);
        }
        let pin = |label: &str| dir.path().join(format!("{label}.pem"));
        let section: RoutesSection = serde_json::from_value(serde_json::json!({ "routes": [
            {
                "name": "internal",
                "proof": "verified",
                "pin": [pin("internal")],
                "sink": { "type": "syslog", "address": "internal.test:6514" },
            },
            {
                "name": "external",
                "proof": "verified",
                "pin": [pin("external")],
                "sink": { "type": "syslog", "address": "external.test:6514" },
            },
        ]}))
        .unwrap();
        let (internal, external) = (Arc::new(Recorder::default()), Arc::new(Recorder::default()));
        let by_address = |s: &SinkSection, _: Option<Proven>| -> Result<Arc<dyn Sink>, String> {
            let SinkSection::Syslog(syslog) = s else {
                return Err("not syslog".into());
            };
            let recorder = if syslog.address.starts_with("internal") {
                &internal
            } else {
                &external
            };
            Ok(Arc::clone(recorder) as Arc<dyn Sink>)
        };
        let net = Arc::new(TestNet::default());
        let timing = Timing {
            probe: Duration::from_secs(2),
            settle: Duration::from_millis(20),
            dwell: Duration::from_millis(200),
            recheck: Duration::from_secs(3600),
            hold_first: Duration::from_secs(3600),
            poll: Duration::from_secs(3600),
        };
        let sink = RoutedSink::new(&section, &by_address, Arc::clone(&net) as _, timing).unwrap();
        Self {
            _dir: dir,
            net,
            sink,
            internal,
            external,
            collectors,
        }
    }

    /// Points `name` at the collector `to`, or at nothing.
    fn dns(&self, name: &'static str, to: Option<&str>) {
        self.net.answer(name, to.map(|c| self.collectors[c]));
    }

    async fn send(&self) -> Delivery {
        send(&self.sink).await
    }

    fn sent(&self) -> (usize, usize) {
        let count = |r: &Recorder| r.batches.load(Ordering::SeqCst);
        (count(&self.internal), count(&self.external))
    }

    fn state(&self, key: &str) -> serde_json::Value {
        self.sink.state().unwrap()[key].clone()
    }

    /// Fires the network change signal and waits for the choice it leads to.
    async fn network_changed(&self) {
        let ready = self.sink.ready();
        self.sink.changed().notify_one();
        let moved = tokio::time::timeout(Duration::from_secs(5), ready).await;
        assert!(
            moved.is_ok(),
            "no new choice within 5 s of a network change"
        );
    }
}

async fn send(sink: &RoutedSink) -> Delivery {
    sink.deliver(&[record()], Instant::now() + Duration::from_secs(5))
        .await
}

const MAC: [u8; 6] = [0, 0x11, 0x22, 0x33, 0x44, 0x55];

/// A network a `checked` route on 127.0.0.0/8 and gateway [`MAC`] matches.
fn office() -> Arc<TestNet> {
    let net = Arc::new(TestNet::default());
    *net.gateway.lock().unwrap() = Some(Gateway {
        address: "127.0.0.1".parse().unwrap(),
        mac: MAC,
    });
    net
}

/// Builds a route's real sink, connecting only to its proven address.
fn pinned_sink(section: &SinkSection, proven: Option<Proven>) -> Result<Arc<dyn Sink>, String> {
    let proven = proven.ok_or("a probed route always gets a proven address")?;
    Ok(match section {
        SinkSection::Syslog(s) => {
            Arc::new(SyslogSink::pinned(s.to_sink_config(), proven).map_err(|e| e.to_string())?)
        }
        SinkSection::Http(h) => {
            Arc::new(HttpSink::pinned(h.to_sink_config(), proven).map_err(|e| e.to_string())?)
        }
        SinkSection::Grpc(g) => {
            Arc::new(GrpcSink::pinned(&g.to_sink_config(), proven).map_err(|e| e.to_string())?)
        }
        _ => return Err("not a routed sink".into()),
    })
}

/// A receiver for `kind` on a loopback port, and a count of what it has taken.
async fn receiver(kind: &str) -> (SocketAddr, Box<dyn Fn() -> usize>) {
    match kind {
        "syslog" => {
            let server = serve(None).await;
            let address = server.address;
            (
                address,
                Box::new(move || server.bytes.load(Ordering::SeqCst)),
            )
        }
        "http" => {
            let http = crate::receiver::Receiver::start().await;
            let host = http
                .url
                .trim_start_matches("http://")
                .trim_end_matches("/ingest");
            (host.parse().unwrap(), Box::new(move || http.stored().len()))
        }
        _ => {
            let (url, events) = crate::grpc_sink::receiver(None).await;
            let address = url.trim_start_matches("http://").parse().unwrap();
            (address, Box::new(move || events.load(Ordering::SeqCst)))
        }
    }
}

fn record() -> Record {
    let now = time::OffsetDateTime::now_utc();
    Record {
        id: "id".into(),
        time: Some(now),
        collected: now,
        host: Host {
            id: None,
            name: "laptop".into(),
            os: "linux".into(),
            via: None,
        },
        agent: AgentInfo {
            version: "0.0.0".into(),
            id: "test".into(),
        },
        source: SourceInfo {
            kind: "file".into(),
            name: "logs".into(),
        },
        labels: Labels::default(),
        sequence: None,
        event: serde_json::json!({ "message": "m" }),
    }
}

#[tokio::test]
async fn the_internal_route_is_chosen_while_its_tls_proof_passes() {
    let rig = Rig::new().await;
    rig.dns("internal.test", Some("internal"));
    rig.dns("external.test", Some("external"));
    assert_eq!(rig.send().await, Delivery::Delivered);
    assert_eq!(rig.sent(), (1, 0));
    assert_eq!(rig.state("route"), "internal");
    assert_eq!(rig.state("proof"), "verified");
}

#[tokio::test]
async fn the_external_route_is_chosen_when_the_internal_proof_fails() {
    let rig = Rig::new().await;
    rig.dns("external.test", Some("external"));
    assert_eq!(rig.send().await, Delivery::Delivered);
    assert_eq!(rig.sent(), (0, 1));
    assert_eq!(rig.state("route"), "external");
}

#[tokio::test]
async fn with_neither_proven_the_agent_holds_and_sends_nothing() {
    let rig = Rig::new().await;
    let answer = rig.send().await;
    let Delivery::Retry { reason, .. } = answer else {
        panic!("not a hold: {answer:?}")
    };
    assert!(reason.starts_with("holding"), "{reason}");
    assert!(reason.contains("no internal.test"), "{reason}");
    assert!(reason.contains("no external.test"), "{reason}");
    assert_eq!(rig.sent(), (0, 0));
    assert_eq!(rig.state("route"), serde_json::Value::Null);
    assert_eq!(rig.state("holds"), 1);
}

#[tokio::test]
async fn a_hijacked_dns_answer_fails_the_proof_and_the_route_holds() {
    let rig = Rig::new().await;
    rig.dns("internal.test", Some("impostor"));
    let answer = rig.send().await;
    let Delivery::Retry { reason, .. } = answer else {
        panic!("sent through a hijacked route: {answer:?}")
    };
    assert!(
        reason.contains("TLS proof to internal.test:6514"),
        "{reason}"
    );
    assert!(reason.contains("certificate"), "{reason}");
    assert_eq!(rig.sent(), (0, 0), "nothing went to the impostor's route");

    rig.dns("external.test", Some("external"));
    rig.network_changed().await;
    assert_eq!(rig.send().await, Delivery::Delivered);
    assert_eq!(
        rig.sent(),
        (0, 1),
        "the external route, never the hijacked one"
    );
}

#[tokio::test]
async fn a_network_change_proves_the_routes_again() {
    let rig = Rig::new().await;
    rig.dns("internal.test", Some("internal"));
    rig.dns("external.test", Some("external"));
    assert_eq!(rig.send().await, Delivery::Delivered);
    assert_eq!(rig.sent(), (1, 0));

    // Off the corporate network: the internal name no longer resolves.
    rig.dns("internal.test", None);
    rig.network_changed().await;
    assert_eq!(rig.send().await, Delivery::Delivered);
    assert_eq!(rig.sent(), (1, 1));

    // Back on it: the internal route is taken again once it has been proven for the dwell.
    rig.dns("internal.test", Some("internal"));
    rig.sink.changed().notify_one();
    let moved_up = eventually(Duration::from_secs(5), || rig.state("route") == "internal").await;
    assert!(moved_up, "still on {}", rig.state("route"));
    assert_eq!(rig.send().await, Delivery::Delivered);
    assert_eq!(rig.sent(), (2, 1));
}

#[tokio::test]
async fn a_checked_route_matches_the_gateway_and_subnet_and_needs_an_accepted_connect() {
    let dir = tempfile::tempdir().unwrap();
    let collector = tls_server(dir.path(), "office", "office.test")
        .await
        .address;
    let section: RoutesSection = serde_json::from_value(serde_json::json!({ "routes": [{
        "name": "office",
        "checked": { "gateway_mac": ["00:11:22:33:44:55"], "subnets": ["127.0.0.0/8"] },
        "sink": { "type": "syslog", "address": "office.test:514", "transport": "tcp" },
    }]}))
    .unwrap();
    let recorder = Arc::new(Recorder::default());
    let build = |_: &SinkSection, _: Option<Proven>| Ok(Arc::clone(&recorder) as Arc<dyn Sink>);
    let net = office();
    net.answer("office.test", Some(collector));
    let sink = RoutedSink::new(&section, &build, Arc::clone(&net) as _, Timing::default()).unwrap();
    let deadline = || Instant::now() + Duration::from_secs(5);
    assert_eq!(
        sink.deliver(&[record()], deadline()).await,
        Delivery::Delivered
    );
    assert_eq!(sink.state().unwrap()["proof"], "checked");

    net.gateway.lock().unwrap().as_mut().unwrap().mac[5] = 0x66;
    let ready = sink.ready();
    sink.changed().notify_one();
    tokio::time::timeout(Duration::from_secs(5), ready)
        .await
        .unwrap();
    let held = sink.deliver(&[record()], deadline()).await;
    let Delivery::Retry { reason, .. } = held else {
        panic!("another gateway's network was taken as the office: {held:?}")
    };
    assert!(reason.contains("not a listed MAC"), "{reason}");
}

#[tokio::test]
async fn records_go_to_the_proven_address_never_a_later_dns_answer() {
    let sinks = [
        (
            "syslog",
            json!({ "type": "syslog", "address": "collector.test:514", "transport": "tcp" }),
        ),
        (
            "http",
            json!({ "type": "http", "endpoints": [{ "url": "http://collector.test/ingest" }] }),
        ),
        (
            "grpc",
            json!({ "type": "grpc", "url": "http://collector.test" }),
        ),
    ];
    for (kind, sink) in sinks {
        let ((a, at_a), (b, at_b)) = (receiver(kind).await, receiver(kind).await);
        let section: RoutesSection = serde_json::from_value(json!({ "routes": [{
            "name": "office",
            "checked": { "gateway_mac": ["00:11:22:33:44:55"], "subnets": ["127.0.0.0/8"] },
            "sink": sink,
        }]}))
        .unwrap();
        let net = office();
        net.answer("collector.test", Some(a));
        let routed = RoutedSink::new(
            &section,
            &pinned_sink,
            Arc::clone(&net) as _,
            Timing::default(),
        )
        .unwrap();
        assert_eq!(send(&routed).await, Delivery::Delivered, "{kind}");
        let reached = eventually(Duration::from_secs(5), || at_a() > 0).await;
        assert!(reached, "{kind}: nothing reached the proven address");

        // The name now answers B, and nothing has proven it.
        net.answer("collector.test", Some(b));
        let before = at_a();
        assert_eq!(send(&routed).await, Delivery::Delivered, "{kind}");
        let reached = eventually(Duration::from_secs(5), || at_a() > before).await;
        assert!(
            reached,
            "{kind}: the second batch missed the proven address"
        );
        assert_eq!(at_b(), 0, "{kind}: an unproven DNS answer got records");
    }
}

#[tokio::test]
async fn a_proven_address_that_stops_accepting_drops_the_route_and_it_holds() {
    let dir = tempfile::tempdir().unwrap();
    let genuine = tls_server(dir.path(), "genuine", "collector.test").await;
    let impostor = tls_server(dir.path(), "impostor", "collector.test").await;
    let section: RoutesSection = serde_json::from_value(json!({ "routes": [{
        "name": "office",
        "proof": "verified",
        "sink": {
            "type": "syslog",
            "address": "collector.test:6514",
            "tls": { "extra_ca": [dir.path().join("genuine.pem")], "exclusive": true },
        },
    }]}))
    .unwrap();
    let net = Arc::new(TestNet::default());
    net.answer("collector.test", Some(genuine.address));
    let routed = RoutedSink::new(
        &section,
        &pinned_sink,
        Arc::clone(&net) as _,
        Timing::default(),
    )
    .unwrap();
    assert_eq!(send(&routed).await, Delivery::Delivered);
    let reached = eventually(Duration::from_secs(5), || {
        genuine.bytes.load(Ordering::SeqCst) > 0
    })
    .await;
    assert!(reached, "nothing reached the collector");

    // The collector goes, and the name now answers with an impostor.
    genuine.task.abort();
    let gone = eventually(Duration::from_secs(5), || {
        genuine.open.load(Ordering::SeqCst) == 0
    })
    .await;
    assert!(gone, "the collector's connections are still open");
    net.answer("collector.test", Some(impostor.address));
    let refused = send(&routed).await;
    assert!(matches!(refused, Delivery::Retry { .. }), "{refused:?}");
    let held = eventually(Duration::from_secs(5), || {
        routed.state().unwrap()["route"].is_null()
    })
    .await;
    assert!(held, "still on {}", routed.state().unwrap()["route"]);
    let Delivery::Retry { reason, .. } = send(&routed).await else {
        panic!("sent after the proven address went away")
    };
    assert!(reason.contains("TLS proof"), "{reason}");
    assert_eq!(
        impostor.bytes.load(Ordering::SeqCst),
        0,
        "the impostor got records"
    );
}

#[tokio::test]
async fn a_beacon_proof_sends_to_the_sinks_own_port_on_the_proven_host() {
    let dir = tempfile::tempdir().unwrap();
    let beacon = tls_server(dir.path(), "beacon", "collector.test").await;
    let collector = serve(None).await;
    let section: RoutesSection = serde_json::from_value(json!({ "routes": [{
        "name": "office",
        "proof": "verified",
        "pin": [dir.path().join("beacon.pem")],
        "beacon": 6514,
        "sink": {
            "type": "syslog",
            "address": format!("collector.test:{}", collector.address.port()),
            "transport": "tcp",
        },
    }]}))
    .unwrap();
    // The test's DNS ignores the port, so the proof reaches the beacon.
    let net = Arc::new(TestNet::default());
    net.answer("collector.test", Some(beacon.address));
    let routed = RoutedSink::new(
        &section,
        &pinned_sink,
        Arc::clone(&net) as _,
        Timing::default(),
    )
    .unwrap();
    assert_eq!(send(&routed).await, Delivery::Delivered);
    net.answer("collector.test", None);
    assert_eq!(
        send(&routed).await,
        Delivery::Delivered,
        "no lookup after the proof"
    );
    let reached = eventually(Duration::from_secs(5), || {
        collector.bytes.load(Ordering::SeqCst) > 0
    })
    .await;
    assert!(reached, "nothing reached the sink's port");
    assert_eq!(
        beacon.bytes.load(Ordering::SeqCst),
        0,
        "records went to the beacon"
    );
}

#[test]
fn route_config_is_checked_at_load() {
    let dir = tempfile::tempdir().unwrap();
    let pin = dir.path().join("ca.pem");
    let issued = rcgen::generate_simple_self_signed(vec!["c.test".to_owned()]).unwrap();
    std::fs::write(&pin, issued.cert.pem()).unwrap();
    let pin = pin.display().to_string().replace('\\', "/");
    let route = |fields: &str| {
        format!(
            "sink:\n  type: routes\n  routes:\n    - {{ name: a, {fields} }}\n    - {{ name: b, proof: static, sink: {{ type: http, endpoints: [{{ url: 'https://b.test' }}] }} }}\n"
        )
    };
    let syslog = "sink: { type: syslog, address: 'c.test:514', transport: tcp }";
    let cases = [
        (
            route(&format!("pin: ['{pin}'], beacon: 6514, {syslog}")),
            "",
        ),
        (
            route(&format!(
                "proof: verified, pin: ['{pin}'], beacon: 6514, {syslog}"
            )),
            "",
        ),
        (
            route(&format!(
                "checked: {{ gateway_mac: ['00:11:22:33:44:55'], subnets: ['10.0.0.0/8'] }}, {syslog}"
            )),
            "",
        ),
        (
            route(syslog),
            "sink.routes[0]: nothing can prove this route",
        ),
        (
            route(&format!("proof: verified, {syslog}")),
            "sink.routes[0].pin: `verified` needs",
        ),
        (
            route(&format!("pin: ['{pin}'], {syslog}")),
            "sink.routes[0].beacon: a plaintext sink",
        ),
        (
            route(&format!("proof: static, beacon: 1, {syslog}")),
            "sink.routes[0].proof: a static route",
        ),
        (
            route(&format!(
                "checked: {{ gateway_mac: ['00:11'], subnets: ['10.0.0.0/8'] }}, {syslog}"
            )),
            "sink.routes[0].checked.gateway_mac",
        ),
        (
            route(&format!(
                "checked: {{ gateway_mac: ['00:11:22:33:44:55'], subnets: ['10.0.0.0'] }}, {syslog}"
            )),
            "sink.routes[0].checked.subnets",
        ),
        (
            route("pin: ['ca.pem'], sink: { type: http, endpoints: [{ url: 'https://c.test' }] }"),
            "sink.routes[0].pin[0]",
        ),
        (
            route("proof: static, sink: { type: syslog, address: 'c.test' }"),
            "sink.routes[0].sink.address",
        ),
        (
            route("proof: static, sink: { type: file, path: '/var/x.ndjson' }"),
            "sink.routes[0].sink: a route sends to",
        ),
        (
            route("proof: static, sink: { type: http, endpoints: [{ url: 'https://c.test' }] }")
                .replace("name: b", "name: a"),
            "sink.routes[1].name",
        ),
        (
            "sink: { type: routes, routes: [] }\n".to_owned(),
            "sink.routes: at least one route",
        ),
        (
            route(&format!(
                "pin: ['{pin}'], sink: {{ type: http, proxy: system, endpoints: [{{ url: 'https://c.test' }}] }}"
            )),
            "sink.routes[0].sink: a proven route connects only where it proved",
        ),
        (
            route(&format!(
                "pin: ['{pin}'], sink: {{ type: http, endpoints: [{{ url: 'https://c.test' }}, {{ url: 'https://d.test' }}] }}"
            )),
            "sink.routes[0].sink: every endpoint must be on `c.test`",
        ),
        (
            route(
                "proof: static, sink: { type: http, proxy: system, endpoints: [{ url: 'https://c.test' }] }",
            ),
            "",
        ),
    ];
    for (i, (text, needle)) in cases.into_iter().enumerate() {
        let path = dir.path().join(format!("agent{i}.yaml"));
        std::fs::write(&path, &text).unwrap();
        let loaded = AgentConfig::load(&path);
        match (needle, loaded) {
            ("", Ok(config)) => assert!(matches!(config.sink, SinkSection::Routes(_)), "{text}"),
            ("", Err(e)) => panic!("{text}\nrefused: {e}"),
            (needle, Ok(_)) => panic!("{text}\naccepted, wanted `{needle}`"),
            (needle, Err(e)) => {
                assert!(e.to_string().contains(needle), "wanted `{needle}` in: {e}");
            }
        }
    }
}
