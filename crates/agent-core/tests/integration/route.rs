// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/route.rs
// Purpose:   Location routes: proofs choose the route and its address, hold, and re-prove
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::assert_matches;
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_core::config::{AgentConfig, SinkSection};
use agent_core::grpc_sink::GrpcSink;
use agent_core::http_sink::HttpSink;
use agent_core::otlp_sink::{OtlpProtocol, OtlpSink};
use agent_core::record::{AgentInfo, Host, Record, SourceInfo};
use agent_core::route::{
    Gateway, Link, Net, Proven, Reach, ResolveFuture, RoutedSink, RoutesSection, Timing,
};
use agent_core::sink::{Delivery, DeliveryFuture, Sink};
use agent_core::syslog_sink::SyslogSink;
use hickory_proto::op::{Message, OpCode, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record as DnsRecord, RecordType};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
#[cfg(target_os = "linux")]
use tokio::net::TcpStream;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Notify;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::{RootCertStore, ServerConfig};

use crate::common::{WAIT, eventually};

/// DNS answers, a gateway and the network's facts, as the test sets them. Loopback has one
/// address, so a port stands in for each host.
#[derive(Default)]
struct TestNet {
    answers: Mutex<HashMap<&'static str, Vec<SocketAddr>>>,
    gateway: Mutex<Option<Gateway>>,
    link: Mutex<Link>,
}

impl TestNet {
    fn answer(&self, name: &'static str, address: Option<SocketAddr>) {
        let mut answers = self.answers.lock().unwrap();
        match address {
            Some(address) => answers.insert(name, vec![address]),
            None => answers.remove(name),
        };
    }
}

impl Net for TestNet {
    fn gateway(&self) -> Option<Gateway> {
        *self.gateway.lock().unwrap()
    }

    fn link(&self) -> Link {
        *self.link.lock().unwrap()
    }

    /// The test fires the change signal itself.
    fn watch(&self, _changed: Arc<Notify>) -> Option<Box<dyn Send + Sync>> {
        Some(Box::new(()))
    }

    fn resolve<'a>(&'a self, host: &'a str, _port: u16) -> ResolveFuture<'a> {
        let answer = self.answers.lock().unwrap().get(host).cloned();
        Box::pin(async move {
            answer.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no {host}")))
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
    tls_server_with(
        dir,
        label,
        crate::common::self_signed(vec![name.to_owned()]),
    )
    .await
}

/// A TLS [`Server`] presenting `issued`, its certificate written to `<label>.pem` in `dir`.
async fn tls_server_with(
    dir: &Path,
    label: &str,
    issued: rcgen::CertifiedKey<rcgen::KeyPair>,
) -> Server {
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
    /// Answers at the deadline, as a collector that takes too long does.
    hangs: AtomicBool,
    refuses: AtomicBool,
}

impl Sink for Recorder {
    fn deliver<'a>(&'a self, _: &'a [Record], deadline: Instant) -> DeliveryFuture<'a> {
        self.batches.fetch_add(1, Ordering::SeqCst);
        let hangs = self.hangs.load(Ordering::SeqCst);
        let refuses = self.refuses.load(Ordering::SeqCst);
        Box::pin(async move {
            if refuses {
                return Delivery::Reject {
                    reason: "400".into(),
                };
            }
            if hangs {
                tokio::time::sleep_until(deadline).await;
                return Delivery::Retry {
                    after: None,
                    reason: "timed out".into(),
                };
            }
            Delivery::Delivered
        })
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
        // No DNS over HTTPS cross-check, which would reach the internet.
        let section: RoutesSection = serde_json::from_value(serde_json::json!({ "routes": [
            {
                "name": "internal",
                "proof": "verified",
                "pin": [pin("internal")],
                "dns": { "fallback": [] },
                "sink": { "type": "syslog", "address": "internal.test:6514" },
            },
            {
                "name": "external",
                "proof": "verified",
                "pin": [pin("external")],
                "dns": { "fallback": [] },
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
            Arc::new(SyslogSink::pinned(&s.to_sink_config(), proven).map_err(|e| e.to_string())?)
        }
        SinkSection::Http(h) => {
            Arc::new(HttpSink::pinned(h.to_sink_config(), proven).map_err(|e| e.to_string())?)
        }
        SinkSection::Grpc(g) => {
            Arc::new(GrpcSink::pinned(&g.to_sink_config(), proven).map_err(|e| e.to_string())?)
        }
        SinkSection::Otlp(o) => {
            let stamp = &record().stamp;
            let config = o.to_sink_config();
            let sink = OtlpSink::pinned(&config, proven, &stamp.host, &stamp.agent);
            Arc::new(sink.map_err(|e| e.to_string())?)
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
        "otlp grpc" | "otlp http" => {
            let protocol = if kind == "otlp grpc" {
                OtlpProtocol::Grpc
            } else {
                OtlpProtocol::Http
            };
            let taken = crate::otlp_sink::Collector::start(
                protocol,
                Arc::new(|_| crate::otlp_sink::Answer::Accept),
            )
            .await;
            let address = taken.url.trim_start_matches("http://").parse().unwrap();
            (address, Box::new(move || taken.taken_messages().len()))
        }
        _ => {
            let (url, events) = crate::grpc_sink::receiver(crate::grpc_sink::Answer::Store).await;
            let address = url.trim_start_matches("http://").parse().unwrap();
            (address, Box::new(move || events.lock().unwrap().len()))
        }
    }
}

fn record() -> Record {
    let now = time::OffsetDateTime::now_utc();
    Record {
        id: "id".into(),
        time: Some(now),
        collected: now,
        stamp: agent_core::record::Interned::new(agent_core::record::Stamp {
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
        }),
        labels: agent_core::record::Interned::default(),
        tags: agent_core::tags::Tags::default(),
        sequence: None,
        threat: None,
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
async fn a_route_that_has_taken_nothing_says_so_when_it_refuses_a_batch() {
    let rig = Rig::new().await;
    rig.dns("internal.test", Some("internal"));
    rig.dns("external.test", Some("external"));
    rig.external.refuses.store(true, Ordering::SeqCst);
    assert_eq!(rig.send().await, Delivery::Delivered);
    rig.dns("internal.test", None);
    rig.network_changed().await;
    let reason = || "400".to_owned();
    let new = Delivery::Unconfirmed { reason: reason() };
    assert_eq!(rig.send().await, new);
    assert_eq!(rig.send().await, new, "until it takes one");
    rig.external.refuses.store(false, Ordering::SeqCst);
    assert_eq!(rig.send().await, Delivery::Delivered);
    rig.external.refuses.store(true, Ordering::SeqCst);
    assert_eq!(rig.send().await, Delivery::Reject { reason: reason() });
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

/// The proof handshakes on the sink's own TLS profile: `cnsa2` rejects the collector's P-256
/// certificate without an exception for it.
#[tokio::test]
async fn the_tls_proof_uses_the_sinks_profile() {
    let exception = serde_json::json!({ "name": "p256", "reason": "P-256 collector", "signatures": "public_pki" });
    for (tls, proven) in [
        (serde_json::json!({ "exception": exception }), true),
        (serde_json::json!({ "profile": "cnsa2" }), false),
    ] {
        let profile = tls.to_string();
        let dir = tempfile::tempdir().unwrap();
        // rcgen's default key is P-384 from 0.14.12, which cnsa2 accepts, so the key is named.
        let signing_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["collector.test".to_owned()])
            .unwrap()
            .self_signed(&signing_key)
            .unwrap();
        let p256 = rcgen::CertifiedKey { cert, signing_key };
        let collector = tls_server_with(dir.path(), "collector", p256).await;
        let section: RoutesSection = serde_json::from_value(serde_json::json!({ "routes": [{
            "name": "only",
            "proof": "verified",
            "pin": [dir.path().join("collector.pem")],
            "dns": { "fallback": [] },
            "sink": {
                "type": "syslog",
                "address": "collector.test:6514",
                "tls": tls,
            },
        }]}))
        .unwrap();
        let recorder = Arc::new(Recorder::default());
        let build = |_: &SinkSection, _: Option<Proven>| -> Result<Arc<dyn Sink>, String> {
            Ok(Arc::clone(&recorder) as Arc<dyn Sink>)
        };
        let net = Arc::new(TestNet::default());
        net.answer("collector.test", Some(collector.address));
        let routed =
            RoutedSink::new(&section, &build, Arc::clone(&net) as _, Timing::default()).unwrap();
        let answer = send(&routed).await;
        if proven {
            assert_eq!(answer, Delivery::Delivered, "{profile}");
        } else {
            let Delivery::Retry { reason, .. } = answer else {
                panic!("{profile}: sent without a proof: {answer:?}")
            };
            assert!(reason.contains("TLS proof"), "{profile}: {reason}");
            assert_eq!(recorder.batches.load(Ordering::SeqCst), 0, "{profile}");
        }
    }
}

#[tokio::test]
async fn one_answer_that_takes_too_long_leaves_the_route_where_it_was() {
    let rig = Rig::new().await;
    rig.dns("internal.test", Some("internal"));
    rig.dns("external.test", Some("external"));
    assert_eq!(rig.send().await, Delivery::Delivered);
    rig.internal.hangs.store(true, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_millis(300);
    let slow = rig.sink.deliver(&[record()], deadline).await;
    assert_matches!(slow, Delivery::Retry { .. });
    rig.internal.hangs.store(false, Ordering::SeqCst);
    let moved = tokio::time::timeout(Duration::from_secs(1), rig.sink.ready()).await;
    assert!(moved.is_err(), "the collector still accepts connections");
    assert_eq!(rig.send().await, Delivery::Delivered);
    assert_eq!(rig.sent(), (3, 0));
}

/// A listener whose queue is full, so a connect to it gets no answer, as at an address that drops
/// packets. It stays so while the streams are held. Linux drops the connect, where Windows and
/// macOS may refuse it.
#[cfg(target_os = "linux")]
async fn silent() -> (SocketAddr, tokio::net::TcpListener, Vec<TcpStream>) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let address = listener.local_addr().unwrap();
    let mut held = Vec::new();
    while let Ok(connected) =
        tokio::time::timeout(Duration::from_millis(500), TcpStream::connect(address)).await
    {
        held.push(connected.unwrap());
    }
    (address, listener, held)
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_address_or_a_proof_that_never_answers_leaves_the_next_its_turn() {
    let dir = tempfile::tempdir().unwrap();
    let (hole, _listener, _held) = silent().await;
    let collector = tls_server(dir.path(), "collector", "office.test")
        .await
        .address;
    // Accepts a connection and never says a word of TLS.
    let mute = serve(None).await.address;
    let pin = json!([dir.path().join("collector.pem")]);
    let checked = json!({ "gateway_mac": ["00:11:22:33:44:55"], "subnets": ["127.0.0.0/8"] });
    // (the route's proof keys, the name's addresses, the proof it passes)
    let cases = [
        (
            json!({ "proof": "verified", "pin": pin }),
            vec![hole, collector],
            "verified",
        ),
        (
            json!({ "checked": checked }),
            vec![hole, collector],
            "checked",
        ),
        (
            json!({ "pin": pin, "checked": checked }),
            vec![mute],
            "checked",
        ),
    ];
    for (proof, addresses, want) in cases {
        let mut route = json!({
            "name": "office",
            "dns": { "fallback": [] },
            "sink": { "type": "syslog", "address": "office.test:514", "transport": "tcp" },
        });
        let keys = proof.as_object().unwrap().clone();
        route.as_object_mut().unwrap().extend(keys);
        let section: RoutesSection = serde_json::from_value(json!({ "routes": [route] })).unwrap();
        let recorder = Arc::new(Recorder::default());
        let build = |_: &SinkSection, _: Option<Proven>| Ok(Arc::clone(&recorder) as Arc<dyn Sink>);
        let net = office();
        net.answers.lock().unwrap().insert("office.test", addresses);
        let timing = Timing {
            probe: Duration::from_secs(4),
            ..Timing::default()
        };
        let sink = RoutedSink::new(&section, &build, net as _, timing).unwrap();
        let answer = sink.deliver(&[record()], Instant::now() + WAIT).await;
        assert_eq!(answer, Delivery::Delivered, "{proof}");
        assert_eq!(sink.state().unwrap()["proof"], want, "{proof}");
    }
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

    // Back at the office, with nothing listening where its collector is.
    let closed = tokio::net::TcpSocket::new_v4().unwrap();
    closed.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    net.gateway.lock().unwrap().as_mut().unwrap().mac = MAC;
    net.answer("office.test", Some(closed.local_addr().unwrap()));
    sink.changed().notify_one();
    // The choice stays held, so no signal tells when the new check is done.
    let refused = async {
        loop {
            let held = sink.deliver(&[record()], deadline()).await;
            let Delivery::Retry { reason, .. } = held else {
                panic!("a collector that takes no connection was used: {held:?}")
            };
            if reason.contains("TCP connect to") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let told = tokio::time::timeout(WAIT, refused).await;
    assert!(told.is_ok(), "the closed port was never named");
}

#[tokio::test]
async fn records_go_to_the_proven_address_never_a_later_dns_answer() {
    for kind in ["syslog", "http", "grpc", "otlp grpc", "otlp http"] {
        let ((a, at_a), (b, at_b)) = (receiver(kind).await, receiver(kind).await);
        // A syslog address names its port, and the sink dials it there. The test's DNS
        // ignores the port, so the address names A's.
        let sink = match kind {
            "syslog" => json!({
                "type": "syslog",
                "address": format!("collector.test:{}", a.port()),
                "transport": "tcp",
            }),
            "http" => {
                json!({ "type": "http", "endpoints": [{ "url": "http://collector.test/ingest" }] })
            }
            "grpc" => json!({ "type": "grpc", "url": "http://collector.test" }),
            otlp => json!({
                "type": "otlp",
                "endpoint": "http://collector.test:80",
                "protocol": otlp.trim_start_matches("otlp "),
            }),
        };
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

        // Proven again, the route is at B, and no connection to A is kept.
        if kind != "syslog" {
            let ready = routed.ready();
            routed.changed().notify_one();
            let moved = async {
                let mut ready = std::pin::pin!(ready);
                while at_b() == 0 {
                    let wait = Duration::from_millis(20);
                    let woke = tokio::time::timeout(wait, ready.as_mut()).await.is_ok();
                    assert!(
                        !woke,
                        "{kind}: A accepts still, so a wait it asked for stands"
                    );
                    let _ = send(&routed).await;
                }
            };
            let told = tokio::time::timeout(WAIT, moved).await;
            assert!(told.is_ok(), "{kind}: the new proof was never used");
            let before = at_a();
            assert_eq!(send(&routed).await, Delivery::Delivered, "{kind}");
            assert_eq!(at_a(), before, "{kind}: records went on to the old address");
        }
    }
}

#[tokio::test]
async fn a_new_address_ends_the_wait_when_the_old_one_is_gone() {
    let old = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (new, _) = receiver("syslog").await;
    // The test's DNS ignores the port, so the address names the old one's.
    let address = format!("collector.test:{}", old.local_addr().unwrap().port());
    let section: RoutesSection = serde_json::from_value(json!({ "routes": [{
        "name": "office",
        "checked": { "gateway_mac": ["00:11:22:33:44:55"], "subnets": ["127.0.0.0/8"] },
        "sink": { "type": "syslog", "address": address, "transport": "tcp" },
    }]}))
    .unwrap();
    let net = office();
    net.answer("collector.test", Some(old.local_addr().unwrap()));
    let timing = Timing {
        settle: Duration::from_millis(20),
        ..Timing::default()
    };
    let routed = RoutedSink::new(&section, &pinned_sink, Arc::clone(&net) as _, timing).unwrap();
    assert_eq!(send(&routed).await, Delivery::Delivered);

    drop(old);
    net.answer("collector.test", Some(new));
    let ready = routed.ready();
    routed.changed().notify_one();
    let woke = tokio::time::timeout(WAIT, ready).await;
    assert!(
        woke.is_ok(),
        "the sender waits on at an address that is gone"
    );
}

#[tokio::test]
async fn a_proven_address_that_stops_accepting_drops_the_route_and_it_holds() {
    let dir = tempfile::tempdir().unwrap();
    let genuine = tls_server(dir.path(), "genuine", "collector.test").await;
    let impostor = tls_server(dir.path(), "impostor", "collector.test").await;
    let section: RoutesSection = serde_json::from_value(json!({ "routes": [{
        "name": "office",
        "proof": "verified",
        "dns": { "fallback": [] },
        "sink": {
            "type": "syslog",
            "address": format!("collector.test:{}", genuine.address.port()),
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
    assert_matches!(refused, Delivery::Retry { .. });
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
async fn a_proven_address_that_stops_accepting_leaves_its_route_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let first = tls_server(dir.path(), "first", "first.test").await;
    let replacement = tls_server(dir.path(), "next", "first.test").await;
    let other = tls_server(dir.path(), "other", "other.test").await;
    let port = |server: &Server| server.address.port();
    let mut route = verified(dir.path(), "first", "first.test", port(&first), "first");
    let trusted = ["first.pem", "next.pem"].map(|name| dir.path().join(name));
    route["sink"]["tls"]["extra_ca"] = json!(trusted);
    let fallback = verified(dir.path(), "other", "other.test", port(&other), "other");
    let section: RoutesSection =
        serde_json::from_value(json!({ "routes": [route, fallback] })).unwrap();
    let net = Arc::new(TestNet::default());
    net.answer("first.test", Some(first.address));
    net.answer("other.test", Some(other.address));
    let timing = Timing {
        dwell: Duration::from_secs(3600),
        ..Timing::default()
    };
    let routed = RoutedSink::new(&section, &pinned_sink, Arc::clone(&net) as _, timing).unwrap();
    assert_eq!(send(&routed).await, Delivery::Delivered);
    assert_eq!(routed.state().unwrap()["route"], "first");

    // The collector goes and its name answers another that proves itself. Only a route dropped
    // for its dead address has to wait out the dwell again.
    first.task.abort();
    let gone = eventually(Duration::from_secs(5), || {
        first.open.load(Ordering::SeqCst) == 0
    })
    .await;
    assert!(gone, "the collector's connections are still open");
    net.answer("first.test", Some(replacement.address));
    assert_matches!(send(&routed).await, Delivery::Retry { .. });
    let moved = eventually(WAIT, || routed.state().unwrap()["route"] == "other").await;
    assert!(moved, "still on {}", routed.state().unwrap()["route"]);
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

/// What the test's DNS servers answer for any name.
#[derive(Clone, Copy)]
enum Answer {
    Address(Ipv4Addr),
    NoSuchName,
}

fn dns_reply(query: &[u8], answer: Answer) -> Vec<u8> {
    let query = Message::from_vec(query).unwrap();
    let mut reply = Message::response(query.metadata.id, OpCode::Query);
    reply.add_queries(query.queries.clone());
    let asked = &query.queries[0];
    match answer {
        Answer::NoSuchName => reply.metadata.response_code = ResponseCode::NXDomain,
        Answer::Address(ip) if asked.query_type() == RecordType::A => {
            reply.add_answer(DnsRecord::from_rdata(
                asked.name().clone(),
                60,
                RData::A(A(ip)),
            ));
        }
        Answer::Address(_) => {}
    }
    reply.to_vec().unwrap()
}

/// A DNS over HTTPS resolver on loopback, named by IP, and the roots its certificate passes.
struct Resolver {
    url: String,
    roots: RootCertStore,
    asked: Arc<AtomicUsize>,
}

async fn resolver(answer: Answer) -> Resolver {
    let issued = crate::common::self_signed(vec!["127.0.0.1".to_owned()]);
    let mut roots = RootCertStore::empty();
    roots.add(issued.cert.der().clone()).unwrap();
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der()));
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![issued.cert.der().clone()], key)
        .unwrap();
    let tls = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/dns-query", listener.local_addr().unwrap());
    let asked = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&asked);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (tls, count) = (tls.clone(), Arc::clone(&count));
            tokio::spawn(async move {
                let Ok(mut stream) = tls.accept(stream).await else {
                    return;
                };
                let Some(query) = request_body(&mut stream).await else {
                    return;
                };
                count.fetch_add(1, Ordering::SeqCst);
                let reply = dns_reply(&query, answer);
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/dns-message\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n",
                    reply.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&reply).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    Resolver { url, roots, asked }
}

/// The body of one HTTP/1.1 request.
pub async fn request_body(stream: &mut (impl AsyncRead + Unpin)) -> Option<Vec<u8>> {
    let mut read = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await.ok().filter(|&n| n > 0)?;
        read.extend_from_slice(&chunk[..n]);
        let Some(end) = read.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&read[..end]).to_lowercase();
        let length: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))?
            .trim()
            .parse()
            .ok()?;
        let body = end + 4..end + 4 + length;
        if read.len() >= body.end {
            return Some(read[body].to_vec());
        }
    }
}

/// A plain DNS server on a loopback UDP port.
async fn dns_server(answer: Answer) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&dns_reply(&buf[..n], answer), from).await;
        }
    });
    address
}

/// A verified syslog route to `host:port` that trusts only `<pin>.pem` in `dir`, with no DNS
/// over HTTPS resolver.
fn verified(dir: &Path, name: &str, host: &str, port: u16, pin: &str) -> serde_json::Value {
    json!({
        "name": name,
        "proof": "verified",
        "dns": { "fallback": [] },
        "sink": {
            "type": "syslog",
            "address": format!("{host}:{port}"),
            "tls": { "extra_ca": [dir.join(format!("{pin}.pem"))], "exclusive": true },
        },
    })
}

fn reason(answer: &Delivery) -> &str {
    match answer {
        Delivery::Retry { reason, .. } => reason,
        other => panic!("not held: {other:?}"),
    }
}

#[tokio::test]
async fn a_failed_tls_proof_is_cross_checked_over_dns_over_https() {
    let dir = tempfile::tempdir().unwrap();
    let genuine = tls_server(dir.path(), "genuine", "internal.test").await;
    let impostor = tls_server(dir.path(), "impostor", "internal.test").await;
    let second = tls_server(dir.path(), "second", "internal.test").await;
    let closed = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    // The local answer always reaches the impostor. The sink's port decides whether the
    // resolver's answer is a different address or the same one.
    let (real, same) = (genuine.address.port(), impostor.address.port());
    let another = second.address.port();
    let cases = [
        (
            "hijack",
            real,
            Some(Answer::Address(Ipv4Addr::LOCALHOST)),
            None,
        ),
        (
            "intercepted",
            same,
            Some(Answer::Address(Ipv4Addr::LOCALHOST)),
            Some("TLS intercepted: 127.0.0.1 is a public address of internal.test"),
        ),
        (
            "another impostor",
            another,
            Some(Answer::Address(Ipv4Addr::LOCALHOST)),
            Some("TLS intercepted: every address of internal.test fails the TLS proof"),
        ),
        (
            "no public address",
            real,
            Some(Answer::NoSuchName),
            Some("DNS hijack suspected: internal.test resolved locally to 127.0.0.1"),
        ),
        (
            "no answer",
            real,
            None,
            Some("captive portal suspected: the TLS proof failed at"),
        ),
    ];
    for (case, port, answer, held) in cases {
        let (url, roots, asked) = match answer {
            Some(answer) => {
                let r = resolver(answer).await;
                (r.url, r.roots, Some(r.asked))
            }
            None => (
                format!("https://{closed}/dns-query"),
                RootCertStore::empty(),
                None,
            ),
        };
        let mut route = verified(dir.path(), "internal", "internal.test", port, "genuine");
        route["dns"] = json!({ "fallback": [url] });
        let section: RoutesSection = serde_json::from_value(json!({ "routes": [route] })).unwrap();
        let net = Arc::new(TestNet::default());
        net.answer("internal.test", Some(impostor.address));
        let routed = RoutedSink::new(&section, &pinned_sink, net as _, Timing::default())
            .unwrap()
            .with_doh_roots(roots)
            .unwrap();
        let before = genuine.bytes.load(Ordering::SeqCst);
        let answer = send(&routed).await;
        let finding = routed.state().unwrap()["dns_findings"]["internal"].clone();
        match held {
            None => {
                assert_eq!(answer, Delivery::Delivered, "{case}");
                let reached = eventually(Duration::from_secs(5), || {
                    genuine.bytes.load(Ordering::SeqCst) > before
                })
                .await;
                assert!(reached, "{case}: nothing reached the DNS over HTTPS answer");
                let finding = finding.as_str().unwrap_or_default();
                assert!(
                    finding.starts_with("DNS hijack: internal.test resolved locally to 127.0.0.1"),
                    "{case}: {finding}"
                );
            }
            Some(needle) => {
                let reason = reason(&answer);
                assert!(reason.contains(needle), "{case}: {reason}");
                assert!(finding.as_str().unwrap().contains(needle), "{case}");
            }
        }
        if let Some(asked) = asked {
            assert!(
                asked.load(Ordering::SeqCst) > 0,
                "{case}: no resolver asked"
            );
        }
        for impostor in [&impostor, &second] {
            assert_eq!(
                impostor.bytes.load(Ordering::SeqCst),
                0,
                "{case}: an impostor got records"
            );
        }
    }
}

#[tokio::test]
async fn the_cross_check_never_runs_on_a_verified_network_and_waits_out_a_captive_portal() {
    let dir = tempfile::tempdir().unwrap();
    let genuine = tls_server(dir.path(), "genuine", "internal.test").await;
    let impostor = tls_server(dir.path(), "impostor", "internal.test").await;
    let external = tls_server(dir.path(), "external", "external.test").await;
    let doh = resolver(Answer::Address(Ipv4Addr::LOCALHOST)).await;
    let port = genuine.address.port();
    let mut internal = verified(dir.path(), "internal", "internal.test", port, "genuine");
    internal["dns"] = json!({ "fallback": [doh.url] });
    let port = external.address.port();
    let outside = verified(dir.path(), "external", "external.test", port, "external");
    let section: RoutesSection =
        serde_json::from_value(json!({ "routes": [internal, outside] })).unwrap();
    let net = Arc::new(TestNet::default());
    net.answer("internal.test", Some(impostor.address));
    net.answer("external.test", Some(external.address));
    let timing = Timing {
        settle: Duration::from_millis(20),
        ..Timing::default()
    };
    let routed = RoutedSink::new(&section, &pinned_sink, Arc::clone(&net) as _, timing)
        .unwrap()
        .with_doh_roots(doh.roots)
        .unwrap();
    assert_eq!(send(&routed).await, Delivery::Delivered);
    assert_eq!(routed.state().unwrap()["route"], "external");
    assert_eq!(
        doh.asked.load(Ordering::SeqCst),
        0,
        "asked off a verified network"
    );

    let changed = |link: Reach| {
        *net.link.lock().unwrap() = Link {
            reach: link,
            ..Link::default()
        };
        let ready = routed.ready();
        routed.changed().notify_one();
        tokio::time::timeout(Duration::from_secs(15), ready)
    };
    net.answer("external.test", None);
    changed(Reach::Captive).await.unwrap();
    let held = send(&routed).await;
    assert!(
        reason(&held).contains("the OS reports a captive portal"),
        "{held:?}"
    );
    assert_eq!(
        doh.asked.load(Ordering::SeqCst),
        0,
        "asked behind a captive portal"
    );

    changed(Reach::Internet).await.unwrap();
    assert_eq!(send(&routed).await, Delivery::Delivered);
    assert_eq!(routed.state().unwrap()["route"], "internal");
    assert!(doh.asked.load(Ordering::SeqCst) > 0);
    assert_eq!(impostor.bytes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_route_that_lists_dns_servers_looks_its_host_up_there() {
    // A server that says `localhost` is another address isn't asked.
    for (host, answer) in [
        ("split.test", Ipv4Addr::LOCALHOST),
        ("localhost", Ipv4Addr::new(127, 0, 0, 9)),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let collector = tls_server(dir.path(), "split", host).await;
        let server = dns_server(Answer::Address(answer)).await;
        let port = collector.address.port();
        let mut route = verified(dir.path(), "vpn", host, port, "split");
        route["dns"] = json!({ "servers": [server.to_string()], "fallback": [] });
        let section: RoutesSection = serde_json::from_value(json!({ "routes": [route] })).unwrap();
        // The OS resolver knows nothing of the name.
        let net = Arc::new(TestNet::default());
        let routed = RoutedSink::new(&section, &pinned_sink, net as _, Timing::default()).unwrap();
        assert_eq!(send(&routed).await, Delivery::Delivered, "{host}");
        let reached = eventually(Duration::from_secs(5), || {
            collector.bytes.load(Ordering::SeqCst) > 0
        })
        .await;
        assert!(reached, "{host}: nothing reached the right address");
    }
}

/// Ids of the records each delivery carried.
#[derive(Default)]
struct Ids(Mutex<Vec<String>>);

impl Ids {
    fn seen(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

impl Sink for Ids {
    fn deliver<'a>(&'a self, batch: &'a [Record], _: Instant) -> DeliveryFuture<'a> {
        let ids = batch.iter().map(|r| r.id.clone());
        self.0.lock().unwrap().extend(ids);
        Box::pin(async { Delivery::Delivered })
    }
}

fn record_of(id: &str, kind: &str, event: serde_json::Value) -> Record {
    let mut record = record();
    record.id = id.into();
    record.stamp = record.stamp.with(|s| s.source.kind = kind.into());
    record.event = event;
    record
}

#[tokio::test]
async fn a_metered_network_holds_bulk_records_and_still_sends_heartbeats_and_gaps() {
    let dir = tempfile::tempdir().unwrap();
    let collector = tls_server(dir.path(), "collector", "collector.test").await;
    let batch = [
        record_of("bulk", "file", json!({ "message": "m" })),
        record_of("beat-1", "agent", json!({ "message": "heartbeat" })),
        record_of(
            "gap-1",
            "file",
            json!({ "message": "possible gap", "gap": true }),
        ),
    ];
    let all: Vec<String> = batch.iter().map(|r| r.id.clone()).collect();
    for policy in ["hold", "send"] {
        let port = collector.address.port();
        let route = verified(dir.path(), "office", "collector.test", port, "collector");
        let section: RoutesSection =
            serde_json::from_value(json!({ "routes": [route], "metered": policy })).unwrap();
        let ids = Arc::new(Ids::default());
        let build = |_: &SinkSection, _: Option<Proven>| Ok(Arc::clone(&ids) as Arc<dyn Sink>);
        let net = Arc::new(TestNet::default());
        net.answer("collector.test", Some(collector.address));
        *net.link.lock().unwrap() = Link {
            metered: Some(true),
            source: "test",
            reach: Reach::Internet,
        };
        let timing = Timing {
            settle: Duration::from_millis(20),
            ..Timing::default()
        };
        let routed = RoutedSink::new(&section, &build, Arc::clone(&net) as _, timing).unwrap();
        let deadline = || Instant::now() + Duration::from_secs(5);
        let beat = [record_of("beat-2", "agent", json!({}))];
        if policy == "send" {
            assert_eq!(
                routed.deliver(&batch, deadline()).await,
                Delivery::Delivered
            );
            assert_eq!(ids.seen(), all, "send sends everything");
            assert!(routed.deliver_past_hold(&beat, deadline()).is_none());
            continue;
        }

        let held = routed.deliver(&batch, deadline()).await;
        assert!(reason(&held).contains("metered"), "{held:?}");
        assert_eq!(
            ids.seen(),
            ["beat-1", "gap-1"],
            "only the heartbeat and the gap"
        );
        let again = routed.deliver(&batch, deadline()).await;
        assert_matches!(again, Delivery::Retry { .. });
        assert_eq!(ids.seen(), ["beat-1", "gap-1"], "each goes once");
        let past = routed.deliver_past_hold(&beat, deadline()).unwrap().await;
        assert_eq!(past, Delivery::Delivered);
        let state = routed.state().unwrap();
        assert_eq!(state["bulk_held"], true);
        assert_eq!(state["metered"], true);
        assert_eq!(state["network_source"], "test");

        net.link.lock().unwrap().metered = Some(false);
        let ready = routed.ready();
        routed.changed().notify_one();
        tokio::time::timeout(Duration::from_secs(15), ready)
            .await
            .unwrap();
        assert_eq!(
            routed.deliver(&batch, deadline()).await,
            Delivery::Delivered
        );
        assert_eq!(
            ids.seen()[3..],
            all,
            "the whole batch once the network is free"
        );
        assert!(routed.deliver_past_hold(&beat, deadline()).is_none());
    }
}

#[test]
fn route_config_is_checked_at_load() {
    let dir = tempfile::tempdir().unwrap();
    let pin = dir.path().join("ca.pem");
    let issued = crate::common::self_signed(vec!["c.test".to_owned()]);
    std::fs::write(&pin, issued.cert.pem()).unwrap();
    let pin = pin.display().to_string().replace('\\', "/");
    let route = |fields: &str| {
        format!(
            "sink:\n  type: routes\n  routes:\n    - {{ name: a, {fields} }}\n    - {{ name: b, proof: static, sink: {{ type: http, endpoints: [{{ url: 'https://b.test' }}] }} }}\n"
        )
    };
    let syslog = "sink: { type: syslog, address: 'c.test:514', transport: tcp, allow_insecure_transport: true }";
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
            route("proof: static, sink: { type: udp, address: '127.0.0.1:7400', delivery: none }"),
            "sink.routes[0].sink: a route sends to",
        ),
        (
            route(
                "pin: ['/ca.pem'], sink: { type: otlp, endpoint: 'https://c.test', proxy: system }",
            ),
            "sink.routes[0].sink: a proven route connects only where it proved",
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
        (
            route(&format!(
                "pin: ['{pin}'], dns: {{ servers: ['10.0.0.53', '[fd00::53]:5353'], fallback: [] }}, sink: {{ type: http, endpoints: [{{ url: 'https://c.test' }}] }}"
            )),
            "",
        ),
        (
            route(&format!(
                "pin: ['{pin}'], dns: {{ servers: ['dns.test'] }}, sink: {{ type: http, endpoints: [{{ url: 'https://c.test' }}] }}"
            )),
            "sink.routes[0].dns.servers: `dns.test` is not an IP",
        ),
        (
            route(&format!(
                "pin: ['{pin}'], dns: {{ fallback: ['https://dns.google/dns-query'] }}, sink: {{ type: http, endpoints: [{{ url: 'https://c.test' }}] }}"
            )),
            "sink.routes[0].dns.fallback",
        ),
        (
            route(
                "proof: static, dns: { servers: ['10.0.0.53'] }, sink: { type: http, endpoints: [{ url: 'https://c.test' }] }",
            ),
            "sink.routes[0].proof: a static route",
        ),
    ];
    for (i, (text, needle)) in cases.into_iter().enumerate() {
        let path = dir.path().join(format!("agent{i}.yaml"));
        std::fs::write(&path, &text).unwrap();
        let loaded = AgentConfig::load(&path);
        match (needle, loaded) {
            ("", Ok(config)) => assert_matches!(config.sink, SinkSection::Routes(_), "{text}"),
            ("", Err(e)) => panic!("{text}\nrefused: {e}"),
            (needle, Ok(_)) => panic!("{text}\naccepted, wanted `{needle}`"),
            (needle, Err(e)) => {
                assert!(e.to_string().contains(needle), "wanted `{needle}` in: {e}");
            }
        }
    }
}
