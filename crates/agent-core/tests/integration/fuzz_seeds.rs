// Project:   hyperi-agent
// File:      crates/agent-core/tests/integration/fuzz_seeds.rs
// Purpose:   Replays the fuzz seeds, so every run checks them without a fuzzer
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Every file in `fuzz/seeds/<target>` goes through the entry point its cargo-fuzz target calls.
//! An input that once crashed a parser is kept there as a seed.

use std::fs;
use std::panic::catch_unwind;
use std::path::Path;

use agent_core::fuzz;

type Entry = fn(&[u8]);

const TARGETS: &[(&str, Entry)] = &[
    ("dns", fuzz::dns),
    ("container", fuzz::container),
    ("position", fuzz::position),
    ("cursor_file", fuzz::cursor_file),
    ("lines", fuzz::lines),
    ("fields", fuzz::fields),
    ("config", fuzz::config),
    ("definition", fuzz::definition),
    ("conf", fuzz::conf),
    ("retry_after", fuzz::retry_after),
];

fn seeds(target: &str) -> Vec<(String, Vec<u8>)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/seeds")
        .join(target);
    let found: Vec<_> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| {
            let path = entry.unwrap().path();
            (
                path.file_name().unwrap().to_string_lossy().into_owned(),
                fs::read(&path).unwrap(),
            )
        })
        .collect();
    assert!(!found.is_empty(), "{target} has no seeds");
    found
}

#[test]
fn every_seed_passes_its_fuzz_target() {
    let mut failed = Vec::new();
    for (target, entry) in TARGETS {
        for (name, bytes) in seeds(target) {
            if catch_unwind(|| entry(&bytes)).is_err() {
                failed.push(format!("{target}/{name}"));
            }
        }
    }
    assert!(
        failed.is_empty(),
        "seeds that fail their target: {failed:?}"
    );
}
