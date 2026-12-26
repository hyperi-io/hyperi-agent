// Project:   hyperi-agent
// File:      tests/instr_arms.rs
// Purpose:   Each arm of the instr bench has a count and gives the digest it is held to
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! CI never runs the bench, so this finds a stale count in its size table and an arm that fails.

#![cfg(target_os = "linux")]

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

/// The harness takes the fixtures' folder from the environment, so the arms run in a child.
#[test]
fn each_arm_gives_its_digest_from_one_iteration() {
    if std::env::var_os(bench_harness::CORPUS_VAR).is_none() {
        let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/benches/instr/fixtures");
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "each_arm_gives_its_digest_from_one_iteration"])
            .env(bench_harness::CORPUS_VAR, fixtures)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&child.stdout);
        assert!(child.status.success(), "{said}");
        assert!(said.contains("1 passed"), "{said}");
        return;
    }
    for row in arms::rows().iter().flat_map(|(_, _, rows)| rows) {
        let mut iteration = (row.setup)();
        let batch = records::B as u64;
        let id = (row.workload, row.name);
        assert_eq!(iteration(0), (row.digest, batch), "{id:?}");
    }
}
