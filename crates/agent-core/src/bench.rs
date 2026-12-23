// Project:   hyperi-agent
// File:      crates/agent-core/src/bench.rs
// Purpose:   Entry points for the instr bench, behind the bench-internals feature
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What `benches/instr` calls that the crate otherwise keeps to itself.

use bytes::Bytes;
use scalo::transport::Record as WireRecord;

pub use crate::file_tail::bench::OneFile;
use crate::http_sink::HttpSink;
use crate::otlp_sink::log_entry;
use crate::record::{Host, Record};

/// Each record as JSON, as every sink that sends JSON makes it.
///
/// # Errors
///
/// When a record does not serialise.
pub fn json_payloads(batch: &[Record]) -> Result<Vec<Bytes>, serde_json::Error> {
    crate::sink::json_payloads(batch)
}

/// `batch` as the HTTP sink hands it to its transport.
///
/// # Errors
///
/// When a record does not serialise.
pub fn http_records(batch: &[Record]) -> Result<Vec<WireRecord>, serde_json::Error> {
    HttpSink::encode(batch)
}

/// `batch` as the OTLP sink hands it to its transport, sent from `host`.
#[must_use]
pub fn otlp_entries(batch: &[Record], host: &Host) -> Vec<WireRecord> {
    batch.iter().map(|record| log_entry(record, host)).collect()
}
