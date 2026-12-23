// Project:   hyperi-agent
// File:      benches/instr/w4.rs
// Purpose:   W4, a batch encoded for the wire
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each arm stops where the sink hands the batch to its scalo transport.
//!
//! - `copy_b64`: the batch cloned, the control arm.
//! - `json_b64`: each record as JSON in one buffer.
//! - `http_b64`: then as the HTTP transport's records.
//! - `otlp_b64`: as OTLP log entries instead, an A/B against `http_b64`.

use agent_core::bench::{http_records, json_payloads, otlp_entries};
use bench_harness::Arm;

use crate::arms::arm;
use crate::digests::{ENTRIES, MESSAGES, PAYLOADS};
use crate::records::{Digest, copy, lines, outcome, records};

/// W4's arms.
pub fn arms() -> Vec<Arm> {
    vec![
        arm("W4", "copy_b64", MESSAGES, copy),
        arm("W4", "json_b64", PAYLOADS, || {
            let batch = records();
            let payloads = json_payloads(&batch).expect("the records serialise");
            assert_eq!(payloads, lines("records.jsonl"), "a record's JSON");
            Box::new(move |_| {
                let payloads = json_payloads(&batch).expect("the records serialise");
                let mut digest = Digest::new();
                for payload in &payloads {
                    digest.add(outcome(payload));
                }
                (digest.0, payloads.len() as u64)
            })
        }),
        arm("W4", "http_b64", PAYLOADS, || {
            let batch = records();
            Box::new(move |_| {
                let sent = http_records(&batch).expect("the records serialise");
                let mut digest = Digest::new();
                for record in &sent {
                    digest.add(outcome(&record.payload));
                }
                (digest.0, sent.len() as u64)
            })
        }),
        arm("W4", "otlp_b64", ENTRIES, || {
            let batch = records();
            let host = batch[0].stamp.host.clone();
            Box::new(move |_| {
                let entries = otlp_entries(&batch, &host);
                let mut digest = Digest::new();
                for entry in &entries {
                    let attributes: usize = entry
                        .headers
                        .iter()
                        .map(|(name, value)| name.len() + value.len())
                        .sum();
                    digest.add(outcome(&entry.payload) ^ (attributes as u64) << 32);
                }
                (digest.0, entries.len() as u64)
            })
        }),
    ]
}
