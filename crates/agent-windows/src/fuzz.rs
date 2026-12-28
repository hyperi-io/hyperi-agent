// Project:   hyperi-agent
// File:      crates/agent-windows/src/fuzz.rs
// Purpose:   Fuzzing entry point for the Event Log XML parser
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The entry point the cargo-fuzz target in `fuzz/` and the seed replay test share, so both
//! check the same things.

use agent_core::record::{AgentInfo, Host};

use crate::event::{FORWARDED, Stamps, parse, stamp, to_record, unparsed_record};

/// One rendered event's XML, parsed and made into a record.
pub fn event(data: &[u8]) {
    let xml = String::from_utf8_lossy(data);
    let host = Host {
        id: None,
        name: "fuzz".into(),
        os: "windows".into(),
        via: None,
    };
    let agent = AgentInfo {
        version: "0".into(),
        id: "fuzz".into(),
    };
    let mut stamps = Stamps::new(stamp("fuzz", &host, &agent));
    match parse(&xml) {
        Ok(event) => {
            assert_eq!(event.body["system"]["record_id"].as_u64(), event.record_id);
            assert_eq!(event.body["system"]["channel"], event.channel.as_str());
            assert_eq!(event.body["system"]["computer"], event.computer.as_str());
            for subscribed in ["Security", FORWARDED] {
                let record = to_record(event.clone(), subscribed, &mut stamps);
                assert_eq!(record.event, event.body);
            }
            assert!(serde_json::to_string(&event.body).is_ok());
        }
        Err(error) => {
            let record = unparsed_record(&xml, &error.to_string(), "Security", stamps.local());
            assert_eq!(record.event["xml"], &*xml);
        }
    }
}
