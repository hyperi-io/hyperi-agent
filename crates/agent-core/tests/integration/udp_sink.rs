// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/udp_sink.rs
// Purpose:   One-way UDP sink: records into scalo's receiver, the last packets and refusals
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::assert_matches;
use std::collections::BTreeMap;
use std::sync::Arc;

use agent_core::pipeline::PipelineConfig;
use agent_core::sink::{Delivery, Sink as _};
use agent_core::udp_sink::UdpSink;
use scalo::transport::{
    Record as WireRecord, TransportReceiver, UdpConfig, UdpListenConfig, UdpReceiver,
};
use tokio::net::UdpSocket;
use tokio::time::Instant;

use crate::common::{Fixture, WAIT, append, eventually, pipeline_config, record};

fn sink(address: &str, change: impl FnOnce(&mut UdpConfig)) -> UdpSink {
    let mut config = UdpConfig {
        address: address.to_owned(),
        sender: Some("web1".into()),
        ..UdpConfig::default()
    };
    change(&mut config);
    UdpSink::new(&config).unwrap()
}

fn receiver() -> (UdpReceiver, String) {
    let listen = UdpListenConfig {
        address: "127.0.0.1:0".into(),
        ..UdpListenConfig::default()
    };
    let receiver = UdpReceiver::new(&listen).unwrap();
    let address = receiver.local_addr().unwrap().to_string();
    (receiver, address)
}

/// Takes `count` records, by the text of each event's message.
async fn take(receiver: &UdpReceiver, count: usize) -> BTreeMap<String, WireRecord> {
    let mut got = BTreeMap::new();
    let all = async {
        while got.len() < count {
            for record in receiver.recv(64).await.unwrap().records {
                let body: serde_json::Value = serde_json::from_slice(&record.payload).unwrap();
                let message = body["event"]["message"].as_str().unwrap().to_owned();
                got.insert(message, record);
            }
        }
    };
    tokio::time::timeout(WAIT, all).await.expect("every record");
    got
}

#[tokio::test]
async fn each_record_arrives_whole_with_what_routes_it_beside_it() {
    let (receiver, address) = receiver();
    let sink = sink(&address, |_| {});
    let batch: Vec<_> = (0..50).map(|n| record(&format!("line {n}"))).collect();
    let answer = sink.deliver(&batch, Instant::now() + WAIT).await;
    assert_eq!(answer, Delivery::Delivered);
    let got = take(&receiver, batch.len()).await;
    drop(sink);
    for record in &batch {
        let message = record.event["message"].as_str().unwrap();
        let one = &got[message];
        let sent: serde_json::Value = serde_json::to_value(record).unwrap();
        let body: serde_json::Value = serde_json::from_slice(&one.payload).unwrap();
        assert_eq!(body, sent);
        let header = |name: &str| {
            let (_, value) = one.headers.iter().find(|(key, _)| &**key == name)?;
            Some(String::from_utf8_lossy(value).into_owned())
        };
        assert_eq!(
            header("host.name").as_deref(),
            Some(record.stamp.host.name.as_str())
        );
        assert_eq!(
            header("dataset").as_deref(),
            Some(record.stamp.source.kind.as_str())
        );
        assert_eq!(header("sender").as_deref(), Some("web1"));
    }
}

#[tokio::test]
async fn a_record_no_message_holds_is_rejected_and_nothing_beside_it_goes() {
    let (receiver, address) = receiver();
    let sink = sink(&address, |c| c.max_message_bytes = 4096);
    let batch = [record("small"), record(&"x".repeat(4096))];
    let answer = sink.deliver(&batch, Instant::now() + WAIT).await;
    let Delivery::Reject { reason } = answer else {
        panic!("{answer:?}");
    };
    assert!(reason.contains("max_message_bytes 4096"), "{reason}");
    let last = [record("last")];
    assert_eq!(
        sink.deliver(&last, Instant::now() + WAIT).await,
        Delivery::Delivered
    );
    assert_eq!(
        take(&receiver, 1).await.into_keys().collect::<Vec<_>>(),
        ["last"]
    );
}

#[tokio::test]
async fn a_name_that_does_not_resolve_is_tried_again() {
    let sink = sink("not..a.name:7400", |_| {});
    let batch = [record("one")];
    let answer = sink.deliver(&batch, Instant::now() + WAIT).await;
    drop(sink);
    assert_matches!(answer, Delivery::Retry { .. });
}

/// The receiver counts what it lost at the end by the last count, which goes three times.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stopping_agent_sends_its_last_count() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap().to_string();
    let fixture = Fixture::new();
    append(&fixture.log("app.log"), &["one".to_owned()]);
    let config = PipelineConfig {
        stop_grace: WAIT,
        ..pipeline_config()
    };
    let running = fixture.start_with(
        fixture.tail_config("*.log"),
        Arc::new(sink(&address, |_| {})),
        config,
    );
    let sent = eventually(WAIT, || fixture.stored_offsets() == [4]).await;
    running.stop().await;
    assert!(sent, "the line was never sent");
    let mut packets = Vec::new();
    let mut buf = [0_u8; 2048];
    while let Ok(len) = socket.try_recv(&mut buf) {
        packets.push(buf[..len].to_vec());
    }
    let last = packets.last_chunk::<3>().expect("the last count");
    assert!(last[0] == last[1] && last[1] == last[2], "{last:?}");
}
