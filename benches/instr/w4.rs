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

use crate::arms::Row;
use crate::digests::{ENTRIES, MESSAGES, PAYLOADS};
use crate::records::{Digest, copy, expected, message, outcome, records};

/// W4's arms.
pub fn rows() -> Vec<Row> {
    vec![
        Row::new("W4", "copy_b64", MESSAGES, copy),
        Row::new("W4", "json_b64", PAYLOADS, || {
            let batch = records();
            let payloads = json_payloads(&batch).expect("the records serialise");
            assert_eq!(payloads, expected("records.jsonl"), "a record's JSON");
            Box::new(move |_| {
                let payloads = json_payloads(&batch).expect("the records serialise");
                let mut digest = Digest::new();
                for payload in &payloads {
                    digest.add(outcome(payload));
                }
                (digest.0, payloads.len() as u64)
            })
        }),
        Row::new("W4", "http_b64", PAYLOADS, || {
            let batch = records();
            let sent = http_records(&batch).expect("the records serialise");
            let payloads: Vec<&[u8]> = sent.iter().map(|record| &*record.payload).collect();
            assert_eq!(payloads, expected("records.jsonl"), "a record's JSON");
            Box::new(move |_| {
                let sent = http_records(&batch).expect("the records serialise");
                let mut digest = Digest::new();
                for record in &sent {
                    digest.add(outcome(&record.payload));
                }
                (digest.0, sent.len() as u64)
            })
        }),
        Row::new("W4", "otlp_b64", ENTRIES, || {
            let batch = records();
            let host = batch[0].stamp.host.clone();
            let entries = otlp_entries(&batch, &host);
            let bodies: Vec<&[u8]> = entries.iter().map(|entry| &*entry.payload).collect();
            let messages: Vec<&[u8]> = batch.iter().map(message).collect();
            assert_eq!(bodies, messages, "a record's message");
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
