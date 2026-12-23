// Project:   hyperi-agent
// File:      tests/instr_arms.rs
// Purpose:   Every iteration count of the instr bench names an arm
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! CI never runs the bench, so this finds a stale or missing count in its size table.

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a case that fails to build is the test failing"
)]

#[path = "../benches/instr/arms.rs"]
mod arms;
#[path = "../benches/instr/digests.rs"]
mod digests;
#[path = "../benches/instr/records.rs"]
mod records;
#[path = "../benches/instr/w1.rs"]
mod w1;
#[path = "../benches/instr/w2.rs"]
mod w2;
#[path = "../benches/instr/w3.rs"]
mod w3;
#[path = "../benches/instr/w4.rs"]
mod w4;

#[test]
fn every_iteration_count_names_an_arm() {
    arms::check(&arms::workloads());
}
