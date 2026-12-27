// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/syslog_sink.rs
// Purpose:   Syslog sink: RFC 5424 framing over TCP and TLS, retry and reject
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::assert_matches;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_core::http_sink::TlsSettings;
use agent_core::record::{AgentInfo, Host, Record, SourceInfo};
use agent_core::sink::{Delivery, Sink};
use agent_core::syslog_sink::{SyslogSink, SyslogSinkConfig};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::TcpListener;
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::common::{WAIT, eventually};

type Received = Arc<Mutex<Vec<String>>>;

/// Reads octet-counted frames (RFC 6587) until the peer closes or `limit` messages are in.
async fn read_frames(mut reader: impl AsyncRead + Unpin, out: Received, limit: usize) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut read = 0;
    while let Ok(n) = reader.read(&mut chunk).await {
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
        while let Some(space) = buf.iter().position(|&b| b == b' ') {
            let len: usize = std::str::from_utf8(&buf[..space]).unwrap().parse().unwrap();
            if buf.len() < space + 1 + len {
                break;
            }
            let message = String::from_utf8(buf[space + 1..space + 1 + len].to_vec()).unwrap();
            out.lock().unwrap().push(message);
            buf.drain(..space + 1 + len);
            read += 1;
            if read >= limit {
                return;
            }
        }
    }
}

/// A plain TCP syslog receiver on a free local port.
async fn tcp_receiver() -> (String, Received) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let received = Received::default();
    let out = Arc::clone(&received);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(read_frames(stream, Arc::clone(&out), usize::MAX));
        }
    });
    (address, received)
}

/// A receiver that closes each connection once it has read one message, and the number of
/// connections it has closed.
async fn closing_receiver() -> (String, Received, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let received = Received::default();
    let closed = Arc::new(AtomicUsize::new(0));
    let (out, done) = (Arc::clone(&received), Arc::clone(&closed));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (out, done) = (Arc::clone(&out), Arc::clone(&done));
            tokio::spawn(async move {
                read_frames(stream, out, 1).await;
                done.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    (address, received, closed)
}

/// A TLS syslog receiver for `localhost`, and its certificate as PEM.
async fn tls_receiver() -> (String, Received, String) {
    let issued = crate::common::self_signed(vec!["localhost".to_owned()]);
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
    let port = listener.local_addr().unwrap().port();
    let received = Received::default();
    let out = Arc::clone(&received);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, out) = (acceptor.clone(), Arc::clone(&out));
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(stream).await {
                    read_frames(tls, out, usize::MAX).await;
                }
            });
        }
    });
    (format!("localhost:{port}"), received, issued.cert.pem())
}

fn sink(address: &str, tls: Option<TlsSettings>, max_message_bytes: usize) -> SyslogSink {
    SyslogSink::new(SyslogSinkConfig {
        address: address.to_owned(),
        tls,
        facility: 16,
        app_name: "hyperi-agent".into(),
        max_message_bytes,
    })
    .unwrap()
}

fn record(message: &str) -> Record {
    let when = time::OffsetDateTime::UNIX_EPOCH
        .replace_nanosecond(123_456_789)
        .unwrap();
    Record {
        id: format!("id-{message}"),
        time: Some(when),
        collected: when,
        stamp: agent_core::record::Interned::new(agent_core::record::Stamp {
            host: Host {
                id: None,
                name: "web 01".into(),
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
        event: serde_json::json!({ "message": message }),
    }
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

#[tokio::test]
async fn tcp_messages_are_rfc5424_an_independent_parser_reads() {
    let (address, received) = tcp_receiver().await;
    let syslog = sink(&address, None, 64 * 1024);
    let auth = agent_core::tags::sources().journal_auth;
    let batch = [record("one"), record("two").tagged(auth)];
    assert_eq!(syslog.deliver(&batch, soon()).await, Delivery::Delivered);
    assert!(
        eventually(Duration::from_secs(5), || received.lock().unwrap().len()
            == 2)
        .await
    );

    let messages = received.lock().unwrap().clone();
    for ((text, sent), msgid) in messages.iter().zip(&batch).zip(["file", "linux.auth"]) {
        let parsed = syslog_rfc5424::parse_message(text).unwrap();
        assert_eq!(parsed.facility as i32, 16, "{text}");
        assert_eq!(parsed.severity, syslog_rfc5424::SyslogSeverity::SEV_INFO);
        assert_eq!(parsed.hostname.as_deref(), Some("web01"));
        assert_eq!(parsed.appname.as_deref(), Some("hyperi-agent"));
        assert_eq!(parsed.msgid.as_deref(), Some(msgid));
        assert_eq!(
            parsed.timestamp_nanos,
            Some(123_456_000),
            "six digits at most"
        );
        let body: Record = serde_json::from_str(&parsed.msg).unwrap();
        assert_eq!(&body, sent, "the body carries the whole record");
    }
}

#[tokio::test]
async fn a_closed_port_is_a_retry_and_the_next_batch_reconnects() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    drop(listener);
    let syslog = sink(&address, None, 64 * 1024);
    let first = syslog.deliver(&[record("lost")], soon()).await;
    assert_matches!(first, Delivery::Retry { .. });

    let listener = TcpListener::bind(&address).await.unwrap();
    let received = Received::default();
    let out = Arc::clone(&received);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(read_frames(stream, Arc::clone(&out), usize::MAX));
        }
    });
    assert_eq!(
        syslog.deliver(&[record("again")], soon()).await,
        Delivery::Delivered
    );
    assert!(
        eventually(Duration::from_secs(5), || received.lock().unwrap().len()
            == 1)
        .await
    );
}

#[tokio::test]
async fn a_connection_the_peer_closed_is_replaced_before_the_next_batch_is_written() {
    let (address, received, closed) = closing_receiver().await;
    let syslog = sink(&address, None, 64 * 1024);
    assert_eq!(
        syslog.deliver(&[record("first")], soon()).await,
        Delivery::Delivered
    );
    assert!(
        eventually(Duration::from_secs(5), || closed.load(Ordering::SeqCst)
            == 1)
        .await,
        "the receiver did not close"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;

    let second = syslog.deliver(&[record("second")], soon()).await;
    assert_eq!(second, Delivery::Delivered);
    assert!(
        eventually(Duration::from_secs(5), || received.lock().unwrap().len()
            == 2)
        .await,
        "the second batch was written to a closed connection: {:?}",
        received.lock().unwrap()
    );
    assert!(received.lock().unwrap()[1].contains("second"));
}

#[tokio::test]
async fn a_record_over_the_size_limit_is_rejected_not_cut() {
    let (address, received) = tcp_receiver().await;
    let syslog = sink(&address, None, 480);
    let big = "x".repeat(600);
    // Beside others it is refused before they are sent, or narrowing would send them again.
    for batch in [
        vec![record(&big)],
        vec![record("a"), record(&big), record("b")],
    ] {
        let answer = syslog.deliver(&batch, soon()).await;
        let Delivery::Reject { reason } = answer else {
            panic!("not a reject: {answer:?}")
        };
        assert!(reason.contains("over max_message_bytes 480"), "{reason}");
    }
    let answer = syslog.deliver(&[record("last")], soon()).await;
    assert_eq!(answer, Delivery::Delivered);
    assert!(
        eventually(WAIT, || !received.lock().unwrap().is_empty()).await,
        "the record within the limit never arrived"
    );
    let received = received.lock().unwrap().clone();
    assert_eq!(received.len(), 1, "{received:?}");
    assert!(received[0].contains("last"), "{received:?}");
}

#[tokio::test]
async fn tls_trusts_the_extra_ca_and_refuses_a_certificate_nothing_vouches_for() {
    let (address, received, pem) = tls_receiver().await;
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("receiver.pem");
    std::fs::write(&ca, pem).unwrap();

    let trusted = sink(
        &address,
        Some(TlsSettings {
            extra_ca: vec![ca],
            exclusive: true,
            client_identity: None,
            ..TlsSettings::default()
        }),
        64 * 1024,
    );
    assert_eq!(
        trusted.deliver(&[record("secure")], soon()).await,
        Delivery::Delivered
    );
    assert!(
        eventually(Duration::from_secs(5), || received.lock().unwrap().len()
            == 1)
        .await
    );

    let untrusted = sink(
        &address,
        Some(TlsSettings {
            extra_ca: Vec::new(),
            exclusive: false,
            client_identity: None,
            ..TlsSettings::default()
        }),
        64 * 1024,
    );
    // A refused certificate is the config's to fix, so the batch is held, not retried soon.
    let answer = untrusted.deliver(&[record("refused")], soon()).await;
    assert_matches!(answer, Delivery::Hold { .. });
    assert_eq!(received.lock().unwrap().len(), 1);
}
