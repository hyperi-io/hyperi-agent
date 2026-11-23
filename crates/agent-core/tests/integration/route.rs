// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/route.rs
// Purpose:   Location routes: TLS proofs choose the route, hold, and re-prove on a change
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
use agent_core::record::{AgentInfo, Host, Labels, Record, SourceInfo};
use agent_core::route::{Gateway, Net, ResolveFuture, RoutedSink, RoutesSection, Timing};
use agent_core::sink::{Delivery, DeliveryFuture, Sink};
use tokio::net::TcpListener;
use tokio::sync::Notify;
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

/// A TLS listener with its own self-signed certificate for `name`, written to `<label>.pem` in
/// `dir`.
async fn tls_server(dir: &Path, label: &str, name: &str) -> SocketAddr {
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
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move { drop(acceptor.accept(stream).await) });
        }
    });
    address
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
            collectors.insert(label, tls_server(dir.path(), label, name).await);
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
        let by_address = |s: &SinkSection| -> Result<Arc<dyn Sink>, String> {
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
        let deadline = Instant::now() + Duration::from_secs(5);
        self.sink.deliver(&[record()], deadline).await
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
    let collector = tls_server(dir.path(), "office", "office.test").await;
    let section: RoutesSection = serde_json::from_value(serde_json::json!({ "routes": [{
        "name": "office",
        "checked": { "gateway_mac": ["00:11:22:33:44:55"], "subnets": ["127.0.0.0/8"] },
        "sink": { "type": "syslog", "address": "office.test:514", "transport": "tcp" },
    }]}))
    .unwrap();
    let recorder = Arc::new(Recorder::default());
    let build = |_: &SinkSection| Ok(Arc::clone(&recorder) as Arc<dyn Sink>);
    let net = Arc::new(TestNet::default());
    net.answer("office.test", Some(collector));
    let gateway = |mac| Gateway {
        address: "127.0.0.1".parse().unwrap(),
        mac,
    };
    *net.gateway.lock().unwrap() = Some(gateway([0, 0x11, 0x22, 0x33, 0x44, 0x55]));
    let sink = RoutedSink::new(&section, &build, Arc::clone(&net) as _, Timing::default()).unwrap();
    let deadline = || Instant::now() + Duration::from_secs(5);
    assert_eq!(
        sink.deliver(&[record()], deadline()).await,
        Delivery::Delivered
    );
    assert_eq!(sink.state().unwrap()["proof"], "checked");

    *net.gateway.lock().unwrap() = Some(gateway([0, 0x11, 0x22, 0x33, 0x44, 0x66]));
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
