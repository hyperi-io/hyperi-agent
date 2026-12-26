// Project:   hyperi-agent
// File:      benches/instr/records.rs
// Purpose:   The fixture's lines and records, and the digest every workload checks
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `lines.txt` is 64 log lines, and `records.jsonl` the same lines as the agent's records.
//! `scripts/gen_instr_fixture.py` writes both, the text a scrub leaves, and the digests.

use std::path::PathBuf;

use agent_core::record::Record;
use bench_harness::{BatchIteration, corpus_root, select_all};

/// Records a batch: the whole fixture.
pub const B: usize = 64;

/// The digest before its first outcome, and the multiplier of the `FxHash` step.
const STEP: u64 = 0x517c_c1b7_2722_0a95;

/// What one line adds to a digest: its length and its first and last bytes.
pub fn outcome(bytes: &[u8]) -> u64 {
    let end = |byte: Option<&u8>| byte.copied().map_or(0, u64::from);
    bytes.len() as u64 ^ end(bytes.first()) << 16 ^ end(bytes.last()) << 24
}

/// A digest over outcomes in order, so a dropped, repeated or moved one changes it.
pub struct Digest(pub u64);

impl Digest {
    pub const fn new() -> Self {
        Self(STEP)
    }

    pub const fn add(&mut self, outcome: u64) {
        self.0 = (self.0.rotate_left(5) ^ outcome).wrapping_mul(STEP);
    }
}

/// Where a fixture file is.
pub fn path(name: &str) -> PathBuf {
    corpus_root().join(name)
}

/// The lines of a fixture file an arm reads, selected for the row's fingerprint.
pub fn lines(name: &str) -> Vec<Vec<u8>> {
    let lines = expected(name);
    select_all(&lines);
    lines
}

/// The lines of a fixture file that holds what an arm has to give.
pub fn expected(name: &str) -> Vec<Vec<u8>> {
    let text = bench_harness::fixture(name);
    text.strip_suffix(b"\n")
        .unwrap_or(&text)
        .split(|&b| b == b'\n')
        .map(<[u8]>::to_vec)
        .collect()
}

/// Fails unless the records' messages are the lines of the file `want`.
pub fn check(records: &[Record], want: &str) {
    let text = |line: &[u8]| String::from_utf8_lossy(line).into_owned();
    let got: Vec<String> = records.iter().map(|record| text(message(record))).collect();
    let want: Vec<String> = expected(want).iter().map(|line| text(line)).collect();
    assert_eq!(got, want);
}

/// The fixture's records.
pub fn records() -> Vec<Record> {
    let records: Vec<Record> = lines("records.jsonl")
        .iter()
        .map(|line| serde_json::from_slice(line).expect("a record"))
        .collect();
    assert_eq!(records.len(), B, "the fixture is one batch");
    records
}

/// A record's message.
pub fn message(record: &Record) -> &[u8] {
    record.event["message"].as_str().unwrap_or("").as_bytes()
}

/// The digest of the records' messages.
pub fn digest(records: &[Record]) -> u64 {
    let mut digest = Digest::new();
    for record in records {
        digest.add(outcome(message(record)));
    }
    digest.0
}

/// The control arm's iteration: the batch cloned.
pub fn copy() -> BatchIteration {
    let batch = records();
    Box::new(move |_| {
        let copy = batch.clone();
        (digest(&copy), copy.len() as u64)
    })
}
