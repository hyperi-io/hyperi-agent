// Project:   hyperi-agent
// File:      crates/agent-windows/tests/forwarded_hosts.rs
// Purpose:   The limit on the forwarding hosts one process keeps a stamp for
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The limit on the forwarding hosts one process keeps a stamp for. In a file of its own, because
//! the test uses up the whole process's room.

#![expect(clippy::unwrap_used, reason = "a failed unwrap is the test failing")]

use std::collections::HashSet;

use agent_core::record::{AgentInfo, Host, Record};
use agent_windows::event::{FORWARDED, Stamps, parse, stamp, to_record};

const MAX_HOSTS: usize = 16_384;

fn forwarded(computer: &str, stamps: &mut Stamps) -> Record {
    let xml = format!(
        "<Event><System><EventRecordID>1</EventRecordID><Channel>Security</Channel>\
         <Computer>{computer}</Computer></System></Event>"
    );
    to_record(parse(&xml).unwrap(), FORWARDED, stamps)
}

fn assert_unknown(record: &Record, computer: &str) {
    assert_eq!(record.stamp.host.name, "unknown-forwarder");
    assert_eq!(record.stamp.host.id, None);
    assert_eq!(record.stamp.host.via.as_deref(), Some("wec1"));
    assert_eq!(record.event["system"]["computer"], computer);
}

#[test]
fn past_the_limit_a_forwarded_event_is_from_an_unknown_forwarder_in_every_reader() {
    let host = Host {
        id: Some("guid".into()),
        name: "wec1".into(),
        os: "windows".into(),
        via: None,
    };
    let agent = AgentInfo {
        version: "0.1.0".into(),
        id: "a1".into(),
    };
    let local = stamp("default", &host, &agent);
    let mut first = Stamps::new(local);
    let long = "h".repeat(256);
    assert_unknown(&forwarded(&long, &mut first), &long);

    let named: HashSet<String> = (0..MAX_HOSTS)
        .map(|n| {
            forwarded(&format!("host{n}"), &mut first)
                .stamp
                .host
                .name
                .clone()
        })
        .collect();
    assert_eq!(named.len(), MAX_HOSTS);
    assert!(
        !named.contains("unknown-forwarder"),
        "a host under the limit has no name"
    );
    assert_unknown(&forwarded("one-more", &mut first), "one-more");

    // A restarted source makes new stamps over the same ones kept.
    let mut second = Stamps::new(local);
    assert_unknown(&forwarded("another", &mut second), "another");
    let known = forwarded("host7", &mut second);
    assert_eq!(known.stamp.host.name, "host7");
    assert_eq!(known.stamp, forwarded("host7", &mut first).stamp);

    // A source renamed by a reload takes no more room.
    let mut renamed = Stamps::new(stamp("renamed", &host, &agent));
    let known = forwarded("host7", &mut renamed);
    assert_eq!(known.stamp.host.name, "host7");
    assert_eq!(known.stamp.source.name, "renamed");
}
